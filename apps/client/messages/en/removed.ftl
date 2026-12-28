# SPDX-License-Identifier: AGPL-3.0-only
# The words of the app of a device that was removed from its account, and of the
# gate when the state of this device cannot be read.

## The stored chats, for reading only

removed-read-bar = This device was removed from your account. You can only read the messages stored on it.
removed-read-status = Reading only
removed-read-pick = Choose a chat to read it
removed-read-none-title = There are no chats on this device
removed-read-none-text = This device no longer gets new messages.
removed-read-requests = Message requests may also be stored on this device. They are not shown here.

## The state of this device cannot be read

removed-state-title = The state of this device cannot be read
removed-state-text = Pigeon Swarm cannot tell whether this device still belongs to your account. It goes on only after it has read that. If this keeps happening, the data on this device may be damaged.

## The deletion of the account data on this device

removed-delete-offer-title = Account data on this device
removed-delete-offer-text = You can delete it when you no longer need to read it.
removed-delete-action = Delete the account data
removed-delete-title = Delete the account data on this device?
removed-delete-body = This deletes the messages, the message requests, the contacts and the keys of your account from this device. Pigeon Swarm cannot bring them back.
profile-remove-copy-text = If this profile folder was copied, the other one is not deleted, but it can stop opening.
removed-delete-note = This changes nothing in your account or on your other devices. The settings file stays here. It holds your language and the address of your node.
removed-delete-keep = Keep it
removed-delete-busy-title = Deleting the account data
removed-delete-busy-text = Keep Pigeon Swarm open until this is done.
removed-delete-refused-title = Nothing was deleted
removed-delete-refused-text = Pigeon Swarm could not start the deletion. Unlock it, then try again.
removed-delete-wrong-password = Your password could not be confirmed. Type it again.
removed-delete-linking-text = This device is still sending your account to another device. Wait until that ends, then try again. It can take several minutes.
removed-delete-partial-title = The deletion did not finish
removed-delete-partial-text = Some of the account data may be gone, and some may still be on this device. Try again. If this keeps happening, check that you can change the files in the profile folder.
removed-delete-left-title = Something is left on this device
removed-delete-left-gone = The files with your messages and your contacts were deleted from this device.
removed-delete-left-what = What is left
removed-delete-left-entry = An entry of this profile may still be in the key store of this computer. It holds no messages, and it opens nothing without the deleted files.
removed-delete-left-file = A small file in the profile folder that says which key store was used. It holds no messages, and it opens nothing without the deleted files.
removed-delete-left-damaged = A damaged file in the profile folder that Pigeon Swarm cannot use. An entry of this profile may still be in the key store of this computer. Trying again does not change this. To make a new account, use another profile folder.
removed-delete-done = The account data was deleted from this device.
removed-delete-lost-text = Without that key Pigeon Swarm cannot check your password, so it cannot delete the data here.
removed-delete-lost-by-hand = You can delete it yourself. First read what you still need: after Pigeon Swarm is closed, this data may never open again. Then close Pigeon Swarm, check that the folder below holds nothing else you need, delete the whole folder and empty the trash. An entry of this profile may stay in the key store of this computer. It holds no messages, and it opens nothing without the deleted files.
removed-delete-lost-folder = Profile folder

## A start that finds the key file alone, or one that cannot be used

removed-stopped-title = The account data in this folder is incomplete
removed-stopped-text = The key file is here, but the file with the messages is not. A deletion that did not finish leaves this. If you moved the messages file away, this key file is the only one that opens it, and nothing can replace it.
removed-stopped-delete = Delete what is left
removed-stopped-done = What was left of the account in this folder was deleted.
removed-stopped-left-gone = The key file was deleted from this folder.
removed-key-file-title = The key file in this folder cannot be used
removed-key-file-text = It is damaged, or another version of Pigeon Swarm made it. Without it, the messages in this folder cannot be opened. If you have a copy of the whole folder, keep it. If you used a newer version of Pigeon Swarm here, open the folder with that version.
