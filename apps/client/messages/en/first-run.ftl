# SPDX-License-Identifier: AGPL-3.0-only
# The first-run screens: welcome, unlock, and the steps of the setup.

## Notice

first-run-notice-password-only-banner-title = No hardware or system key store protects this account
first-run-notice-password-only-banner-text = Your data depends on your password alone. Use a long password.
first-run-notice-unknown-protection-banner-title = Protection level not known
first-run-notice-unknown-protection-banner-text = Pigeon Swarm could not tell how the key of this device is protected. It may depend on your password alone. Use a long password.
first-run-notice-system-login-title = This device has no hardware key store
first-run-notice-system-login-text = Your key is protected by your system login only. A password is required.
first-run-notice-no-key-store-now-title = No key store is available right now
first-run-notice-no-key-store-now-text = Neither the hardware key store nor the system login store answers. Try again, or use a password alone, with its warning.
first-run-notice-key-store-lost-title = The key store cannot be used
first-run-notice-key-store-lost-text = Setup cannot continue on this device right now.
first-run-notice-target-refused-title = This computer cannot hold an account yet
first-run-notice-target-refused-text = This build does not create accounts on this operating system. Nothing was changed.
first-run-notice-open-elsewhere-title = This account is open in another window
first-run-notice-open-elsewhere-text = Close the other Pigeon Swarm, then try again.
first-run-notice-folder-taken-title = This folder already has an account
first-run-notice-folder-taken-text = Choose another profile folder to make a new account. Nothing was changed.
first-run-notice-node-unreachable-title = Cannot reach this node
first-run-notice-node-unreachable-text = Check the address and your internet connection, then try again.
first-run-notice-seed-step-starts-again-title = Setup has to start again
first-run-notice-seed-step-starts-again-text = That seed is discarded. You get a new seed to write down.

## Not built

first-run-not-built-link-device = Linking with another device
first-run-not-built-node-discovery = Finding nodes on your network
first-run-not-built-unlock-open-on-this-system = Opening an account on this operating system

## Welcome

first-run-welcome-title = Welcome to Pigeon Swarm
first-run-welcome-body = Private messages and communities, run by the people who use them.
first-run-welcome-create = Create a new account
first-run-welcome-existing = I already have an account
first-run-welcome-interrupted-title = The last account setup did not finish
first-run-welcome-interrupted-text = Start again.
first-run-welcome-folder-missing-title = The profile folder does not exist
first-run-welcome-folder-missing-text = If you moved or renamed it, put it back. Then close Pigeon Swarm and open it again.
first-run-welcome-folder-unusable-title = The profile folder cannot be used
first-run-welcome-folder-unusable-text = Check that you can read and write the folder, then try again.

## A messages file with no key file

first-run-no-key-title = The key file is missing
first-run-no-key-text = This folder has the file where an account keeps its messages, but not its key file. Without the key file, no password opens it, and no new account can be made in this folder. Do not delete the file in this folder: its messages may be nowhere else. Pigeon Swarm has not changed it.
first-run-no-key-put-back = If you moved the key file away or have a copy of it, close Pigeon Swarm, put the key file in this folder and open the app again the same way as this time.
first-run-no-key-new-folder = Use a new profile folder

## Unlock

first-run-unlock-title = Unlock Pigeon Swarm
first-run-unlock-lead = Type your password to open your account on this device.
first-run-unlock-password-label = Password
first-run-unlock-unlock = Unlock
first-run-unlock-forgot = Forgot your password? Your recovery seed can restore your account on this device.
first-run-unlock-restore = Restore from seed
first-run-unlock-unlocking = Unlocking
first-run-unlock-unlocking-body = This takes a moment on purpose: it makes your password hard to guess.
first-run-unlock-anyway-title = One attempt with the memory you have
first-run-unlock-anyway-text = Unlocking may slow your computer down or close other apps. Nothing is changed if it fails. If your password is wrong, the next attempt checks the memory again.
first-run-unlock-anyway-label = Unlock anyway
first-run-unlock-spent-line = That was your one attempt with less memory. The next attempt checks the memory again.
first-run-unlock-improving = Improving the protection of your key
first-run-unlock-improving-body = This happens once and takes a few seconds longer. If you close the app now, nothing is lost and it will try again next time.
first-run-unlock-wrong-password = Could not unlock. Check your password and try again. Press Show to see what you type.
first-run-unlock-retry = Retry
first-run-unlock-try-anyway-label = Try anyway
first-run-unlock-memory-title = Not enough free memory to check your password
first-run-unlock-retry-line = Retry asks for your password again. It is cleared as soon as you send it.
first-run-unlock-try-anyway-line = Trying anyway may slow your computer down or close other apps. Nothing is changed if it fails.
first-run-unlock-alloc-failed-title = Your computer could not give Pigeon Swarm enough memory
first-run-unlock-alloc-failed-text = Close some apps and try again. Nothing was changed.
first-run-unlock-temporary-title = The key store is not available right now
first-run-unlock-temporary-text = Unlock it, then try again. Nothing was changed on this computer.
first-run-unlock-temporary-support = If it never comes back, you can restore your account from your recovery seed.
first-run-unlock-another-store-title = A different key store answered
first-run-unlock-another-store-text = The key store that answered is not the one this account was set up with. Your device key may still be in the old key store. Nothing was changed on this computer.
first-run-unlock-another-store-retry-line = Switch back to the old key store, or unlock it, then retry.
first-run-unlock-another-store-gone-action = The old key store is gone
first-run-unlock-another-store-gone-title = Is the old key store gone?
first-run-unlock-another-store-gone-text = Choose this only if the old key store cannot be opened any more, for example because you removed it. Nothing is deleted. Restoring from your recovery seed creates a new profile next to the old one, and Retry stays available.
first-run-unlock-another-store-gone-confirm = Yes, it is gone
first-run-unlock-another-store-gone-cancel = Cancel
first-run-unlock-another-store-gone-line = You said the old key store is gone. You can restore your account from your recovery seed. If the old key store comes back, Retry still works.
first-run-unlock-lost-title = The device key is unavailable
first-run-unlock-lost-notice-text = This computer no longer has the key that protects your data. This can happen if the security chip was reset or your data was moved here from another computer.
first-run-unlock-lost-body = Nothing was deleted.
first-run-unlock-link = Link with another device
first-run-unlock-adapter-fault-title = The key store returned an unexpected result
first-run-unlock-adapter-fault-text = Pigeon Swarm stopped before changing anything. Close the app and open it again.
first-run-unlock-adapter-support = If it keeps happening, you can restore your account from your recovery seed.
first-run-unlock-another-build-title = This build of Pigeon Swarm cannot read the key of your account
first-run-unlock-another-build-text = Another build stored that key, and the build that made your account still opens it. Leave the account folder as it is, or move it whole. A restore from your recovery seed does not bring back the messages and contacts that are only here. Nothing was changed on this computer.
first-run-unlock-close-app-label = Close Pigeon Swarm
first-run-unlock-lost-notice-title = { "" }
first-run-unlock-locked-title = Pigeon Swarm is locked
first-run-unlock-locked-text = Your account is closed on this device until you unlock it.
first-run-unlock-locked-draft = Text that was still in a message box was not kept. A message that the chat shows as not sent is still there.
first-run-unlock-locked-send = A message you just sent may not have been sent. Check the chat after you unlock.
first-run-unlock-locked-account = Account that was open
first-run-unlock-removed-title = This device was removed from your account.
first-run-unlock-removed-text = Unlock to see the notice.
first-run-unlock-memory-short =
    Checking your password needs about { $needed_unit ->
        [gigabytes] { $needed_whole }.{ $needed_tenth } GB
       *[megabytes] { $needed_whole } MB
    } of free memory and about { $available_unit ->
        [gigabytes] { $available_whole }.{ $available_tenth } GB
       *[megabytes] { $available_whole } MB
    } is free now. Close some apps and retry.
first-run-unlock-confirmed-title = The node confirmed your account
first-run-unlock-confirmed-text = Pigeon Swarm could not open it right away. Type your password to open it.
first-run-unlock-damaged-title = Your account cannot be opened on this computer
first-run-unlock-damaged-text = Something this computer keeps for it is damaged and cannot be read. Pigeon Swarm deleted nothing. Keep your recovery seed.
first-run-unlock-not-opened-title = Your account did not open
first-run-unlock-not-opened-files = Pigeon Swarm could not use the files that hold your account. Check that the profile folder is complete and that you can read and write it, then try again. Pigeon Swarm deleted nothing.
first-run-unlock-not-opened-missing = Something that every account keeps in its files is missing from yours. Pigeon Swarm deleted nothing. Keep your recovery seed.
first-run-unlock-not-opened-self-test = Pigeon Swarm tests its encryption before it opens an account, and the test failed. It read none of your files. Close the app and open it again.
first-run-unlock-not-opened-node = Your account names a node by an address that Pigeon Swarm cannot read. Pigeon Swarm deleted nothing. Keep your recovery seed.
first-run-unlock-not-opened-session = Pigeon Swarm could not start your account. Try again. If it keeps happening, close the app and open it again.
first-run-unlock-not-opened-busy = Pigeon Swarm already has an account open. Close the app and open it again.
first-run-unlock-not-opened-unknown = Pigeon Swarm does not know why. Try again. If it keeps happening, close the app and open it again.
first-run-unlock-not-handed-title = Your chats cannot be shown
first-run-unlock-not-handed-not-open = There was no open account to show. Close Pigeon Swarm, open it again and unlock your account.
first-run-unlock-not-handed-not-taken = The part of Pigeon Swarm that shows your chats did not take your account. Close Pigeon Swarm, open it again and unlock your account.

## Existing

first-run-existing-title = Add your account to this device
first-run-existing-body = Choose how to bring your account here.
first-run-existing-link-title = Link with another device
first-run-existing-link-text = Scan a code with a device where you are already signed in. Nothing to type.
first-run-existing-restore-title = Restore with your recovery seed
first-run-existing-restore-text = Use the 16 groups you wrote down when you made your account, with or without the check letters. Choose this if you no longer have another device.

## Node

first-run-node-title = Choose a node
first-run-node-body = A node keeps your encrypted messages for you. Your account does not belong to it.
first-run-node-opened-body = Your account is open. Choose the node to connect it to.
first-run-node-address-label = Node name and port
first-run-node-address-placeholder = mynode.example.org:2049
first-run-node-address-help = The owner of the node can give you the name and port. You can also paste the long address with the node ID.
first-run-node-connect = Connect
first-run-node-checking-button = Checking the node
first-run-node-malformed-help = This is not a node address. A long address ends in /p2p/ and the ID of the node.
first-run-node-no-peer-id-help = This address has no node ID. Add /p2p/ and the ID of the node at its end, or type the name and port.
first-run-node-reached-chip = Reached
first-run-node-fact-name = Name and port
first-run-node-id-label = Node ID
first-run-node-id-ends = Ends in …
first-run-node-copy = Copy
first-run-node-copy-id = Copy node ID
first-run-node-copied = Copied
first-run-node-not-copied = Not copied. Select the whole ID and copy it with the keyboard.
first-run-node-reached-text = The node answered and told Pigeon Swarm its ID. If the owner gave you a node ID, compare all of it with this one before you save. Saving keeps this ID: if a different node ever answers for this name, Pigeon Swarm does not use it.
first-run-node-reached-by-id-text = The node answered and its ID matches the one in the address. Saving keeps this ID.
first-run-node-reached-saved-text = The node answered and its ID matches the one you saved for this name.
first-run-node-first-time = This first time, Pigeon Swarm takes the ID from the node that answers. Comparing it with the ID from the owner makes sure it is their node.
first-run-node-use-this = Use this node
first-run-node-see-title = What the node can see
first-run-node-see-text = The owner of a node can see when and from which internet address you connect. They cannot read your messages. The service that looks up the node’s name for you, usually your internet provider, also learns that you use this node. Pigeon Swarm looks the name up each time it connects to the node.
first-run-node-see-text-address = The owner of a node can see when and from which internet address you connect. They cannot read your messages.
first-run-node-error-name-title = Check the node name
first-run-node-error-name-text = Use only the letters a to z, digits, hyphens and dots, with no spaces or accents. Example: mynode.example.org:2049.
first-run-node-error-port-title = Check the port
first-run-node-error-port-text = The port is a number from 1 to 65535 after a colon. Example: mynode.example.org:2049.
first-run-node-error-no-address-title = This name does not lead to a node
first-run-node-error-no-address-text = The name did not turn into an internet address that Pigeon Swarm can use. Check how you spelled it, or ask the owner of the node.
first-run-node-error-refused-title = The node did not accept the connection
first-run-node-error-refused-text = The node answered but would not let this device connect. Its owner may limit who can connect. Ask the owner, or try another node.
first-run-node-error-unreachable-title = Cannot reach this node
first-run-node-error-unreachable-text = Check the name and port and your internet connection, then try again.
first-run-node-error-other-id-title = A different node answered
first-run-node-error-other-id-text = The node that answered has a different ID from the one named in the address or saved for this name, so Pigeon Swarm did not use it. Check the address with the owner of the node.
first-run-node-error-destination-title = This address is not one a node can be at
first-run-node-error-destination-text = The name leads to an address that no node can be at, such as 0.0.0.0 or one that reaches many computers at once. Pigeon Swarm did not connect. Check how you spelled it, or ask the owner of the node.
first-run-node-error-connection-title = Nothing accepts the connection
first-run-node-error-connection-text = The name was found, but nothing at that port accepts the connection. Check the port, or ask the owner whether the node is running.
first-run-node-choose-another = Choose another node
first-run-node-error-not-saved-title = The node could not be saved
first-run-node-error-not-saved-text = Pigeon Swarm could not save this node, so it will not use it. Check that the profile folder is yours and closed to other users, then try again.

## Protect

first-run-protect-title = Protect this device
first-run-protect-level-hardware = Hardware-protected
first-run-protect-password-label = Password
first-run-protect-password-help = Use a long password. A few random words work well. Spaces count, also at the start and at the end.
first-run-protect-repeat-label = Repeat password
first-run-protect-repeat-placeholder = Type it again
first-run-protect-use-password-only-instead = Use password only instead
first-run-protect-lower-title = Use password only?
first-run-protect-lower-body = If the key store still does not answer, your password alone will protect this account. Use a long password.
first-run-protect-lower-cancel = Cancel
first-run-protect-lower-confirm = Use password only
first-run-protect-mismatch-help = The passwords do not match. Press Show to compare them.
first-run-protect-edge-space-title = Your password starts or ends with a space
first-run-protect-edge-space-text = You need to type that space every time you enter your password. If you do not want it, take it out. Then repeat the password.
first-run-protect-password-short-help = This password is too short. Add more characters or more words.
first-run-protect-character-help = Character { $count } may not work on your other devices. Choose a different one.
first-run-protect-memory-title = Not enough free memory to set your password
first-run-protect-memory-short =
    Setting your password needs about { $needed_unit ->
        [gigabytes] { $needed_whole }.{ $needed_tenth } GB
       *[megabytes] { $needed_whole } MB
    } of free memory and about { $available_unit ->
        [gigabytes] { $available_whole }.{ $available_tenth } GB
       *[megabytes] { $available_whole } MB
    } is free now. Close some apps and retry.
first-run-protect-password-refused-help = This password cannot be used. Choose a different one.
first-run-protect-unclassified-title = The password could not be checked
first-run-protect-unclassified-text = Try again. Nothing was changed.
first-run-protect-show-repeat = Show repeated password

## Seed

first-run-seed-title = Your recovery seed
first-run-seed-gate-body = This is the only way to get your account back if you lose all your devices. We cannot recover it for you, and nobody else can.
first-run-seed-gate-point-private = Find a private place. Anyone who sees the seed can take over your account.
first-run-seed-gate-point-paper = Have a pen and paper ready. You will write down 16 groups of 4 characters, each with its check letter. The seed works with or without these letters.
first-run-seed-gate-point-once = You will see the seed once. It cannot be shown again.
first-run-seed-show-my-seed = Show my seed
first-run-seed-screen-reader-title = A screen reader will read the seed aloud
first-run-seed-screen-reader-text = Each group is spoken one character at a time and then its check letter, saying zero and letter o, one and letter l. Check that nobody can hear it and that nothing is recording.
first-run-seed-discarded-title = This will be a new seed
first-run-seed-discarded-text = The last seed was discarded. Throw away the notes you made for it, because they will not work.
first-run-seed-interrupted-title = Setup was interrupted
first-run-seed-interrupted-text = The last seed was discarded, so this is a new seed. Throw away any notes you made for the last one.
first-run-seed-left-at-unlock-text = The last setup on this computer did not finish. If it made a new seed, your notes of that seed open nothing. If you were restoring an account, keep its recovery seed: it still opens that account.
first-run-seed-could-not-make-title = A seed could not be made
first-run-seed-could-not-make-text = Try again.
first-run-seed-shown-body = Write all 16 groups on paper, in order, exactly as shown. Letters are lowercase.
first-run-seed-check-letters = The letter or digit in the box after each group is its check letter. Write it down too: it helps find a copying mistake. The seed works with or without these letters.
first-run-seed-look-alikes = 0 is the number zero and o is a letter. 1 is the number one and l is a letter.
first-run-seed-keep-offline-title = Keep it offline
first-run-seed-keep-offline-text = Do not take a photo or screenshot, and do not save it in a file, an email or a cloud note. Anyone who has these characters has your account.
first-run-seed-new-seed-title = This is a new seed
first-run-seed-new-seed-text = The last seed was discarded. The notes you made for it do not work. Throw them away and write this one down.
first-run-seed-written-down = I have written down all 16 groups in order. I know this screen cannot be shown again.
first-run-seed-stop-title = Stop setting up your account?
first-run-seed-stop-body = The seed on this screen will be discarded and cannot be shown again. If you start again, you get a new seed.
first-run-seed-stop-setup = Stop setup
first-run-seed-keep-going = Keep going

## Check

first-run-check-title = Check your notes
first-run-check-answer-help = Type the 4 letters or digits of the group. You can add its check letter or leave it out. Capital letters are fine.
first-run-check-answer-placeholder = 4 or 5 characters
first-run-check-answer-malformed = That was not a whole group, so nothing was checked. Type its 4 letters or digits, with or without its check letter.
first-run-check-one-try-title = If it does not match, you start again
first-run-check-one-try-text = That seed is discarded and you get a new one to write down. Nothing is saved from it.
first-run-check-start-again = Start again with a new seed
first-run-check-check = Check
first-run-check-mismatch-title = That group did not match
first-run-check-mismatch-notice-title = That seed is discarded
first-run-check-mismatch-notice-text = It cannot be used. Throw away the notes you made for it, because they will not work. We will show you a new seed.
first-run-check-show-a-new-seed = Show a new seed
first-run-check-show-group = Show group
first-run-check-body = Type group { $number } of the seed you wrote down. The seed is not shown again.
first-run-check-label = Group { $number }

## Finishing

first-run-finishing-title = Creating your account
first-run-finishing-creating = Protecting your data on this device.
first-run-finishing-publishing = Sending your account to the node.
first-run-finishing-opening = Opening your account.
first-run-finishing-seed-used-up-title = That seed is discarded
first-run-finishing-seed-used-up-text = It cannot be used. Throw away the notes you made for it, because they will not work.
first-run-finishing-incomplete-title = An earlier setup in this folder did not finish
first-run-finishing-incomplete-text = Choose another profile folder to make a new account.
first-run-finishing-create-unclassified-title = Your account could not be created
first-run-finishing-create-unclassified-text = Start again with a new seed.
first-run-finishing-back-to-start = Back to the start
first-run-finishing-unreachable-title = Cannot reach this node
first-run-finishing-unreachable-text = The node did not answer, or it did not prove that it is the node of this address. Your account was not sent. Try again, or enter another node.
first-run-finishing-address-refused-title = This node address cannot be used
first-run-finishing-address-refused-text = Your account was not sent. Check the address, or enter another node.
first-run-finishing-closed-title = This node does not accept new accounts
first-run-finishing-closed-text = The owner of the node has turned off new accounts. Choose another node to create your account.
first-run-finishing-publish-unclassified-title = Your account was not published
first-run-finishing-publish-unclassified-text = Your account was not sent. Try again, or enter another node.
first-run-finishing-session-temporary-title = The key store is not available right now
first-run-finishing-session-temporary-text = Unlock it and try again.
first-run-finishing-session-unclassified-title = Your account could not be opened
first-run-finishing-session-unclassified-text = Try again.
first-run-finishing-keep-open-title = Keep Pigeon Swarm open
first-run-finishing-keep-open-text = Your account has not been sent to a node yet. If you close Pigeon Swarm now, you cannot finish this account later. Keep the recovery seed you wrote down.

## Not published

first-run-not-publishable-title = The node did not confirm your account
first-run-not-publishable-body = Your account is not finished yet, and nothing was deleted. It was set up for the node shown here. You can use it only after this node confirms it.
first-run-not-publishable-fault-title = What happened
first-run-not-publishable-fault-refused = The node answered, but it did not accept what this device sent for your account.
first-run-not-publishable-fault-connection-lost = Pigeon Swarm could not reach the node, or the node did not prove that it is the node of this address, before it confirmed your account.
first-run-not-publishable-fault-not-served-back = Pigeon Swarm asked the node for your account to check it, and the answer was not what this device had sent.
first-run-not-publishable-fault-unknown = Pigeon Swarm could not confirm that the node took your account, and does not know why.
first-run-not-publishable-seed-title = Keep your recovery seed
first-run-not-publishable-seed-text = It belongs to this account. Keep it on paper and offline, where nobody else sees it.
first-run-not-publishable-fault-address = Pigeon Swarm could not use the address of the node, so nothing was sent this time.
first-run-not-publishable-closed-text = The owner of the node has turned off new accounts. Your account was set up for this node, so ask the owner to turn them on, then try this node again.
first-run-not-publishable-full-title = This node has no room for new accounts
first-run-not-publishable-full-text = This node takes no more accounts now. Your account was set up for this node, so ask its owner to make room for one more, then try this node again.
first-run-not-publishable-later-text = You can close Pigeon Swarm and try again later.
first-run-not-publishable-try-again = Try this node again
first-run-not-publishable-other-address = This node has another address
first-run-not-publishable-sending-title = Finishing your account
first-run-not-publishable-unsendable-title = This account can no longer be sent from this computer
first-run-not-publishable-unsendable-text = What this computer keeps is no longer enough to send it, so nothing was sent this time. Nothing was deleted.
first-run-not-publishable-removed-title = This device was removed from your account
first-run-not-publishable-removed-text = It can no longer send or use the account. Nothing was deleted.
first-run-not-publishable-address-body = Type the address this node has now. Your account can only go to this node.
first-run-not-publishable-address-reached = The node answered, and it is the one your account was set up for.
first-run-not-publishable-address-wrong-title = This is not the node of your account
first-run-not-publishable-address-wrong-text = Nothing was sent to it. Check the address, or ask the owner of your node for it.
first-run-not-publishable-address-refused-text = The node answered but would not let this device connect. Its owner may limit who can connect. Ask the owner.

## Not finished

first-run-not-finished-title = This account was not finished
first-run-not-finished-text = As far as this computer knows, it was never sent to a node.
first-run-not-finished-seed-text = Keep the recovery seed of that attempt, at least until your new account works.
first-run-not-finished-backup-text = If this folder was put back from a backup, the account may already exist. Its seed is then what you need to get it back, so keep that seed.
first-run-not-finished-new-account = Make a new account
first-run-not-finished-remove-title = Remove this unfinished account from this computer?
first-run-not-finished-remove-text = Pigeon Swarm removes what this folder holds of it. Then you can make a new account here. You cannot undo this.
first-run-not-finished-remove-note = Keep its recovery seed. If this folder was put back from a backup, the account may already exist, and its seed is what you need to get it back.
first-run-not-finished-keep = Keep it
first-run-not-finished-remove-confirm = Remove it and make a new account
first-run-not-finished-removing = Removing the unfinished account
first-run-not-finished-kept-title = Nothing was removed
first-run-not-finished-kept-text = The unfinished account is still in this folder. To try again, type its password on the next screen. If this keeps happening, make the new account in another profile folder.
first-run-not-finished-partly-title = Only part of it was removed
first-run-not-finished-partly-text = The main data file of the unfinished account is gone, but its key file is still in this folder. No password can open the account from this folder any more. To make a new account, use another profile folder.
first-run-not-finished-left-title = The account was removed, but something is left
first-run-not-finished-left-entry = An entry of it may still be in the key store of this computer. It opens nothing without the removed files. You can make a new account in this folder.
first-run-not-finished-left-file = A small file in this folder says which key store the account used. It opens nothing without the removed files. You can make a new account in this folder.
first-run-not-finished-left-damaged = The file in this folder that says which key store the account used is damaged, and Pigeon Swarm cannot read it. An entry of the account may still be in the key store of this computer. To make a new account, use another profile folder.
first-run-not-finished-unread-title = This folder could not be checked
first-run-not-finished-unread-text = Pigeon Swarm cannot tell what is left of the unfinished account. Check that you can read and change the files in the profile folder, then start Pigeon Swarm again. If this keeps happening, make the new account in another profile folder.

## Names

first-run-names-title = How people see you
first-run-names-body = You can change both names later in the settings, in My account.
first-run-names-display-name-label = Display name
first-run-names-display-name-help = Anything you like. It does not have to be unique.
first-run-names-username-label = Username
first-run-names-username-help = Lowercase letters, numbers, dot and underscore.
first-run-names-find-title = Who can find you in the Public network
first-run-names-find-text = You choose this for each network. A network you join later starts as not published.
first-run-names-done = Done
first-run-names-saving = Saving your names…
first-run-names-radio-not-published-title = Do not publish a username here
first-run-names-radio-full-username-title = Only with my full username
first-run-names-radio-by-name-title = People can find me by name
first-run-names-radio-not-published-text = People can still add you with your contact card.
first-run-names-radio-full-username-text = You decide who gets it.
first-run-names-display-name-refused-help = This name cannot be used. Choose a different one.
first-run-names-not-saved-title = Your name was not saved on the node
first-run-names-not-saved-text = Try again.

## Ready

first-run-ready-title = Your account is ready
first-run-ready-body = Keep your recovery seed somewhere safe and offline. It is the only way back if you lose all your devices.
first-run-ready-node = Node
first-run-ready-protected-by = This device is protected by
first-run-ready-number-label = Your account number
first-run-ready-number-help = Write this number on the same paper as your seed. When you restore, it shows that you typed the right seed.
first-run-ready-open = Open Pigeon Swarm
first-run-ready-tier-hardware = Hardware key and password
first-run-ready-tier-system-login = System login
first-run-ready-tier-password-only = Password only
first-run-ready-tier-unrecognised = Not known
first-run-ready-open-fault-title = Pigeon Swarm could not open your account
first-run-ready-open-fault-text = Close Pigeon Swarm and start it again with the same profile folder. Your account is on this device.

## Restore

first-run-restore-node-body = Choose the node that has your account. Pigeon Swarm asks only this node for it.
first-run-restore-title = Restore from your recovery seed
first-run-restore-body = Type or paste the 16 groups you wrote down, with or without the check letters. Spaces, dashes and capital letters are fine.
first-run-restore-seed-label = Recovery seed
first-run-restore-seed-placeholder = 16 groups of 4 characters
first-run-restore-show-seed = Show the recovery seed
first-run-restore-new-profile-note = Restoring creates a new profile on this device. Nothing is deleted.
first-run-restore-clipboard-help = If you pasted your seed, copy something else when you are done here. The app tries to clear the seed from the clipboard, but only after it accepts the seed. A copy can stay in a clipboard history or on your other devices.
first-run-restore-clipboard-help-manual = If you pasted your seed, copy something else when you are done here. The app does not clear the clipboard on this system. A copy can stay in a clipboard history or on your other devices.
first-run-restore-field-cleared = The field was emptied so that your seed does not stay on the screen. Type or paste it again.
first-run-restore-too-short-help = That seed is too short. Check that you typed all 16 groups.
first-run-restore-character-help = Character { $count } of what you typed, counting spaces and dashes, is not a digit or a letter from a to z. Check it against your notes.
first-run-restore-too-long-help = That seed is too long. A seed has 16 groups of 4 characters. If your notes have a fifth character in each group, type those too.
first-run-restore-between-help = That is too much for 16 groups of 4 characters and too little for 16 groups of 5. Look for a character that is there twice or missing.
first-run-restore-groups-help =
    { $count ->
        [one] The fifth character of a group does not fit the other four. Check this group against your notes:
       *[other] The fifth character of some groups does not fit the other four. Check these groups against your notes:
    }
first-run-restore-unclassified-help = The seed could not be checked. Try again.
first-run-restore-reading = Checking the seed
first-run-restore-looking-title = Looking for your account
first-run-restore-looking-body = Asking the node for this account.
first-run-restore-number-label = Account number
first-run-restore-found-title = Is this your account?
first-run-restore-found-body = This number comes from your seed. Compare it with your account on another device or with your notes. If it is different, you made a typo: go back and check the seed.
first-run-restore-found-line = Found on the node you chose
first-run-restore-no = No, go back
first-run-restore-yes = Yes, this is my account
first-run-restore-none-title = This node has no account for this seed
first-run-restore-none-text = A typo in the seed gives another valid number, so compare the number and the seed with your notes. If both are right, your account may be on another node.
first-run-restore-check-seed = Check the seed
first-run-restore-nothing-changed = Nothing was changed on this computer.
first-run-restore-nothing-left = No account was left on this computer.
first-run-restore-node-refused-title = The node refused the request
first-run-restore-node-refused-text = Check that the date and time on this computer are right, then try again. If that does not help, ask the owner of the node or choose another one.
first-run-restore-list-missing-title = This node has only part of your account
first-run-restore-list-missing-text = It knows the account but not its list of devices, and this device cannot be added without that list. Choose another node.
first-run-restore-records-title = The answer of this node cannot be trusted
first-run-restore-records-text = It gave records that do not check out for this account. Choose a node you trust.
first-run-restore-unclassified-title = Something went wrong
first-run-restore-unclassified-text = Try again, or choose another node.
first-run-restore-busy-title = Recovering your account
first-run-restore-busy-text = Adding this device to your account. This can take a few minutes. Keep Pigeon Swarm open until it is done.
first-run-restore-failed-title = The restore did not finish
first-run-restore-kept-title = Your restore is not finished
first-run-restore-kept-text = This computer keeps what it has so far, so do not delete the profile folder. Finish it now with your seed, or later: Pigeon Swarm asks again after you unlock it. You need both your seed and the password of this device.
first-run-restore-type-again = Type the seed again
first-run-restore-finish = Finish the restore
first-run-restore-done-title = Your account is restored
first-run-restore-done-text = Your account is now on this device.
first-run-restore-done-history = Messages from before are not on this device.
first-run-restore-done-devices = Your other devices stay in your account, also one that you lost or that was stolen. They go on receiving your messages, and this app cannot remove them yet.
first-run-restore-removed-title = The unfinished restore was removed
first-run-restore-removed-text = It had not sent anything to a node. Type your seed to start the restore again.
first-run-restore-revoked-title = This device was removed from your account
first-run-restore-revoked-text = That happened before the restore finished. Type your seed to start the restore again.
first-run-restore-stopped-title = Your restore is not finished
first-run-restore-stopped-text = This computer has part of your account, and you cannot use it yet. You need your recovery seed to finish.
first-run-restore-stopped-node = Use the node the restore started with. For a day, the restore may not be able to finish with another one.
first-run-restore-stopped-note = This finishes the restore that stopped on this computer.
first-run-restore-devices-changed-title = The devices of your account changed
first-run-restore-devices-changed-text = That happened while this device was being added, so it has to be done again.
first-run-restore-list-not-taken-title = The node did not add this device
first-run-restore-list-not-taken-text = It did not take the new list of your devices. Try again in a moment.
first-run-restore-not-listed-title = This node does not show this device in your account
first-run-restore-not-listed-text = Check that it is the node the restore started with, and try again. If this device was removed from your account, this restore cannot be finished. Your seed still works: you can restore your account in another profile folder.
first-run-restore-folder-taken-text = An account was made in this folder in the meantime, and it was not touched. To restore, choose another profile folder.
first-run-restore-other-account-title = That seed is for a different account
first-run-restore-other-account-text = It does not belong to the account that this computer started to restore. Check the seed against your notes.
first-run-restore-stuck-title = The node does not take the last step
first-run-restore-stuck-text = Pigeon Swarm cannot finish this restore. Your seed still works: you can restore your account in another profile folder.
first-run-restore-device-removed-text = This restore cannot be finished. You can delete it and start again. Your seed still works.
first-run-restore-removal-hidden-title = The removal of this device is not confirmed
first-run-restore-removal-hidden-text = The data of this restore says that this device was removed from your account. This node does not show that, so Pigeon Swarm deletes nothing here. Another node that has your account may show it. If none does, this device may still count as one of your devices, and this app cannot remove it yet. Your seed still works: you can restore your account in another profile folder.
first-run-restore-give-up-title = Give up this restore
first-run-restore-give-up-text = You can delete what it left on this device and start again. You type your seed first, and Pigeon Swarm asks before it deletes anything.
first-run-restore-give-up-action = Delete this restore
first-run-restore-give-up-note = This does not finish the restore. Pigeon Swarm finds your account first, then asks before it deletes anything.
first-run-restore-give-up-checking-title = Checking this restore
first-run-restore-give-up-checking-text = This can take a moment. Nothing is deleted yet.
first-run-restore-give-up-question = Delete this restore?
first-run-restore-give-up-keep = Keep it
first-run-restore-give-up-contacts =
    { $count ->
        [one] It holds { $count } contact.
       *[other] It holds { $count } contacts.
    }
first-run-restore-give-up-removed-body = This device was removed from your account, so this restore cannot be finished. Deleting it takes the messages, the contacts and the keys stored in it off this device. Pigeon Swarm cannot bring them back.
first-run-restore-give-up-removed-note = Your account, your other devices and your seed stay as they are. With your seed you can start a new restore.
first-run-restore-give-up-stuck-body = The node does not take the last step of this restore. Deleting it also removes this device from your account, and takes the messages, the contacts and the keys stored in it off this device. Pigeon Swarm cannot bring them back.
first-run-restore-give-up-stuck-first = Before that, Pigeon Swarm tries the last step once more, unless an earlier try to delete it got that far. If the node takes it, your account is restored and nothing is deleted.
first-run-restore-give-up-stuck-copy = If this profile folder was copied, the copy is not deleted, but it is removed from your account too. An account that works in that copy stops working.
first-run-restore-give-up-stuck-note = Your other devices and your seed stay as they are. With your seed you can start a new restore, which adds this device again.
first-run-restore-give-up-busy-title = Deleting this restore
first-run-restore-give-up-left-gone = The files of the unfinished restore were deleted from this device.
first-run-restore-deleted-title = The unfinished restore was deleted
first-run-restore-deleted-text = Your seed still works. Type it to start a new restore.
first-run-restore-given-up-text = No account was left on this computer. An entry of the restore may still be in its key store. It holds no messages. Your seed still works: type it to start a new restore.
first-run-restore-not-given-up-title = Nothing was deleted
first-run-restore-not-given-up-text = The node took the last step this time, so the restore is finished.
first-run-restore-other-node-title = This restore started with another node
first-run-restore-other-node-text = Choose this node to finish it: { $name }
first-run-restore-other-node-wait =
    { $count ->
        [one] You can use a different node in about { $count } hour.
       *[other] You can use a different node in about { $count } hours.
    }
first-run-restore-memory-text = Close some apps, then try again.
first-run-restore-key-store-text = The restore cannot go on on this device right now.
first-run-restore-failed-text = The cause is not known. Try again.
first-run-restore-folder-title = Restore in a new profile folder
first-run-restore-folder-text = Pigeon Swarm does not restore over the data in this folder. Open a terminal, copy this line into it and change the path. Then close Pigeon Swarm and run the line:
first-run-restore-folder-line-linux = pigeon-client --profile-dir '/full/path/of/a/new-folder'
first-run-restore-folder-line-macos = open -n -a "Pigeon Swarm" --args --profile-dir '/full/path/of/a/new-folder'
first-run-restore-folder-path = Put the full path of your new folder, which starts with /, in the place of the example. Keep the quotes around it, and use no ' in the path. The folder above it must exist, and the new folder must not be inside this one. Pigeon Swarm makes the new folder itself.
first-run-restore-folder-then = Choose “I already have an account” there. From then on, that line opens the account in the new folder.
first-run-restore-folder-double-click-macos = A double click does not open it. It opens the default folder of the app, or brings the window that is already open to the front.
first-run-restore-folder-double-click-linux = A start without that line does not open it. It opens the default folder of the app.
first-run-restore-folder-nothing = If nothing opens, check that the path is a full one.
first-run-restore-folder-keep = Keep this folder. The seed does not bring back the messages and contacts that are only here. Restoring in a new folder does not remove this device from your account.

## A new profile folder for any account

first-run-new-folder-title = Use a new profile folder
first-run-new-folder-text = Pigeon Swarm does not write over the file in this folder. Open a terminal, copy this line into it and change the path. Then close Pigeon Swarm and run the line:
first-run-new-folder-then = Make a new account there, or choose “I already have an account”. From then on, that line opens the account in the new folder.
first-run-new-folder-keep = Keep this folder. The messages in that file may be nowhere else, a seed does not bring them back, and nothing opens the file without its key file.

## Spoken characters and group labels

first-run-spoken-zero = zero
first-run-spoken-one = one
first-run-spoken-two = two
first-run-spoken-three = three
first-run-spoken-four = four
first-run-spoken-five = five
first-run-spoken-six = six
first-run-spoken-seven = seven
first-run-spoken-eight = eight
first-run-spoken-nine = nine
first-run-spoken-letter-o = letter o
first-run-spoken-letter-l = letter l
first-run-spoken-letter-y = y
first-run-spoken-letter-b = b
first-run-spoken-letter-v = v
first-run-spoken-check-letter = check letter
first-run-spoken-group = Group { $number }

## Steps

first-run-steps-step = Step { $step } of { $total }
