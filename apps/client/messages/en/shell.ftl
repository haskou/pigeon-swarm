# SPDX-License-Identifier: AGPL-3.0-only
# The words of the shell: the screens after the first run.

## The left bar

shell-bar-home = Home

## The home

shell-home-quiet-title = It is quiet in here
shell-home-quiet-body = Add someone to start talking. Send them your invite, or look them up by username.
shell-home-add-contact = Add a contact
shell-home-share-invite = Share my invite
shell-home-publish-username = Publish my username
shell-home-not-published-title = No username published from this device
shell-home-not-published-text = This device has no published username. People can still add you with your contact card.

## The page while the account closes

shell-locking-title = Locking Pigeon Swarm
shell-locking-text = Your account is closing on this device. The unlock screen opens when that is done.

## The side column and the user bar

shell-side-direct-messages = Direct messages
shell-side-new-message = New message
shell-side-no-chats = No chats yet.
shell-side-user-settings = User settings
shell-user-menu-label = User menu
shell-user-menu-lock = Lock Pigeon Swarm
shell-side-no-own-name = You
shell-side-chats-fault = Your chats could not be read, so this list may be incomplete or out of date.
shell-side-contacts-fault = Your contacts could not be read.
shell-side-show-more-contacts = Show more contacts
shell-side-loading-more-contacts = Loading more contacts…
shell-side-unreadable =
    { $count ->
        [one] { $count } contact cannot be read on this device
       *[other] { $count } contacts cannot be read on this device
    }
shell-side-unreadable-chats =
    { $count ->
        [one] { $count } chat cannot be read on this device
       *[other] { $count } chats cannot be read on this device
    }

## The state of the link to the node, in the user bar

shell-link-connecting = Connecting…
shell-link-not-connected = Not connected
shell-link-connected = Connected
shell-link-partly = Connected, but some messages cannot arrive now
shell-link-unreachable = Cannot reach your node
shell-link-device-removed = This device was removed from your account
shell-link-closed = Your account is closed. Start Pigeon Swarm again.

## Notices shown by more than one screen of the shell

shell-notice-open-not-open-title = Your account is not open
shell-notice-open-not-open-text = Close Pigeon Swarm and start it again with the same profile folder.
shell-notice-open-unreachable-title = Cannot reach this node
shell-notice-open-unreachable-text = You can read the chats stored on this device while Pigeon Swarm keeps trying to reach the node. Check the address and your internet connection, or try again now.
shell-notice-open-refused-title = Your node did not open your inbox
shell-notice-partly-title = Some messages cannot reach you now
shell-notice-partly-text = Your node did not hand over some messages, for example from people who write to you for the first time. Pigeon Swarm keeps trying.
shell-notice-try-again-text = Try again.
shell-notice-open-device-removed-title = This device was removed from your account
shell-notice-open-device-removed-text = Pigeon Swarm is locking your account. Unlock it to see the notice.
shell-notice-closed-title = Your account is closed
shell-notice-start-again-text = Start Pigeon Swarm again.
shell-notice-closed-dot-title = Your account is closed.
shell-notice-transport-title = Could not reach the node.
shell-notice-transport-text = Check your connection and try again.
shell-notice-try-later-text = Try again later.
shell-notice-unnamed-title = A message from someone this app cannot name yet
shell-notice-unnamed-text = It is not kept after you close the app. To talk, ask the sender for their contact card and add it.

## What each marker of the shell says is not built yet

shell-not-built-settings-pages = Your networks
shell-not-built-unreadable-reset = Resetting an unreadable contact
shell-not-built-scan = Scanning a code
shell-not-built-keys-devices = Keys and devices of a contact
shell-not-built-block = Blocking a contact

## The add flow and the own contact card

shell-add-title = Add a contact
shell-add-way-username = Username
shell-add-way-card = Contact card
shell-add-ways = How to add
shell-add-search-label = Username
shell-add-search = Search
shell-add-searching = Searching…
shell-add-not-found = Nobody was found with this username. Check the spelling. Some people can only be found by their full username, the one with a #. You can also ask for their contact card.
shell-add-not-unique-title = More than one person can use the same name.
shell-add-not-unique = Anyone can use this name. Ask the person, on a call you trust, for their account number (User settings, My account) and compare it with the one here. After you add them, compare the safety number. A search by name may also miss people.
shell-add-result-line =
    { $count ->
        [one] 1 account found with this username in the Public network. This search looks only in that network.
       *[other] { $count } accounts found with this username in the Public network. This search looks only in that network.
    }
shell-add-find-format-help = This is not a username. Lowercase letters, numbers, dot and underscore.
shell-add-find-suffix-help = The part after the # is not written correctly. It looks like K7Q2-M9XD-3F6T-HW48, never has I, L, O or U, and has no second #. Check it, or ask for it again.
shell-add-find-not-complete-title = The search did not finish.
shell-add-find-refused-title = Your node did not answer the search.
shell-add-card-label = Contact card
shell-add-card-help = Paste the contact card you were sent.
shell-add-read-card = Read card
shell-add-paste-whole = Paste the whole card, with nothing before or after it.
shell-add-card-for = This card is for
shell-add-card-nodes-title = The nodes of this card can see that you connect.
shell-add-card-nodes-text = If you add this contact, Pigeon Swarm connects now to one or more of these nodes. Later it connects to them, or to the node that this person uses, each time it has to reach this person, also by itself while a message waits. The owners of the nodes can see when and from which internet address you connect, and which account you ask for. They cannot read your messages. The card does not prove who made it.
shell-add-person-node = Your messages can go to the node that this person uses. Its owner can see when and from which internet address you connect. They cannot read your messages.
shell-add-add-card = Add this contact
shell-add-adding = Adding the contact…
shell-add-nodes-changed = Pigeon Swarm now looks for this person through the nodes of the card you just added.
shell-add-nodes-own = Pigeon Swarm now looks for this person through your node, not through the nodes of the earlier card.
shell-add-paste-not-a-card = This is not a contact card. Copy the whole card you were sent and paste it again.
shell-add-paste-too-large = That is too long to be a contact card. Copy only the card, with nothing before or after it, and try again.
shell-add-paste-truncated = The card is cut short. Part of it is missing. Ask for the card again and copy all of it.
shell-add-paste-unknown-version = This card is from a version of Pigeon Swarm that this app does not know. Update Pigeon Swarm here, and ask the person who sent the card to update theirs and send a new one.
shell-add-paste-invalid-count = The card does not say where to reach this person. Ask for a new card.
shell-add-paste-unusable = This card cannot be used. It may have been damaged or changed on the way. Ask for a new card. If it happens again, there may be a problem in the app of the person who sent it.
shell-add-paste-trailing-bytes = There is extra text after the card. Remove what comes after it and try again.
shell-add-paste-closed = Your account is closed. Start Pigeon Swarm again.
shell-add-records-title = This result could not be trusted.
shell-add-records-text = Nobody was added. Ask for the person’s contact card instead.
shell-add-own-title = That is your own account.
shell-add-own-text = Choose someone else.
shell-add-gone-title = This entry is out of date.
shell-add-gone-text = Search again. The person may have changed their username.
shell-add-refused-title = The node did not answer for this account.
shell-add-device-removed-title = This device was removed from your account.
shell-add-store-title = Could not save the contact.
shell-add-store-text = Free some space or restart the app, then try again.
shell-add-not-known-title = It is not known whether the contact was added.
shell-add-not-known-text = Pigeon Swarm could not read your contacts to check. Lock Pigeon Swarm and unlock it, then look for this person in your chats. Add them again only if they are not there.
shell-add-request-title = The contact was not added: a message request cannot be read.
shell-add-request-text = This person has a message request that this device cannot read. Delete that request, then add them again.
shell-add-history-title = The contact was not added: the message history is full.
shell-add-history-text = The message history of this device is full, and this person has messages waiting. Free some space, then add them again.
shell-add-unclassified-title = The contact was not added.
shell-add-keys-compare-text = The key of this account may have been stolen or broken. This person has a message request on this device: compare the number there first, then add them again.
shell-add-keys-text = The key of this account may have been stolen or broken, and you cannot compare the number here. Talk to this person outside Pigeon Swarm, for example on a call you trust, before you rely on this account.
shell-add-keys-first-text = The key of this account may have been stolen or broken. Talk to this person outside Pigeon Swarm, for example on a call you trust, and compare the number with them. You can add them once the numbers match.
shell-add-compare-intro = Ask this person for the safety number in their app. They can read it to you or show it on a call you trust, not in a message. Type it here.
shell-add-compare-mismatch-text = This person was not added. Check each group with them and type it again. If it still does not match, do not add this account.
shell-add-compare-matched = The numbers match. This person is not added yet.
shell-add-compare-changed-title = This account changed while you were checking.
shell-add-compare-changed-text = Compare the number once more.
shell-add-address-text = The node in this card is at an address that is not public, so Pigeon Swarm did not connect to it. Ask this person for a card with a public address.
shell-add-your-card = Your contact card
shell-add-card-loading = Getting your card…
shell-add-copy-hint = Click the card to select it, then press Ctrl+C. Send it to the person you want to talk to.
shell-add-copy-hint-mac = Click the card to select it, then press Command+C. Send it to the person you want to talk to.
shell-add-copied = Copied. Send it to the person you want to talk to.
shell-add-qr-label = Your contact card as a QR code
shell-add-qr-unavailable = Your card is too long for a QR code. Send the text instead.
shell-add-scan = Scan a code
shell-add-card-not-open-title = Your account is not open.
shell-add-card-refused-title = Your node did not accept the request.
shell-add-card-keys-title = Your node did not confirm the keys of this device.
shell-add-card-unclassified-title = Your card could not be made.

## A conversation

shell-chat-details = Chat details
shell-chat-show-older = Show older messages
shell-chat-loading = Loading messages…
shell-chat-loading-older = Loading older messages…
shell-chat-cut-text = This message is longer than what is shown here.
shell-chat-cut-more = Show more of it
shell-chat-cut-spoken-more = More of this message is shown now.
shell-chat-cut-spoken-all = The whole message is shown now.
shell-chat-spoken-new = New message in this chat
shell-chat-newest = Go to the newest message
shell-chat-new-line =
    { $count ->
        [one] New message
       *[other] New messages
    }
shell-chats-new-count =
    { $count ->
        [one] { $count } new message
       *[other] { $count } new messages
    }
shell-chats-new-many = More than 99 new messages
shell-chats-new-cap = 99+
shell-chat-private = Only you and whoever holds this account can read the messages of this chat. Only the safety number proves who that is.
shell-chat-send = Send
shell-chat-placeholder = Write a message
shell-chat-composer-off = Sending is off for this chat
shell-chat-compare-number = Compare number
shell-chat-device-removed =
    { $count ->
        [one] A device was removed from this person’s account.
       *[other] { $count } devices were removed from this person’s account.
    }
shell-chat-device-removed-text =
    { $count ->
        [one] Messages from that device are no longer accepted here.
       *[other] Messages from those devices are no longer accepted here.
    }
shell-chat-device-removed-seen =
    { $count ->
        [one] Seen on this device on
       *[other] The last removal was seen on this device on
    }
shell-chat-device-added =
    { $count ->
        [one] A device was added to this person’s account.
       *[other] { $count } devices were added to this person’s account.
    }
shell-chat-device-added-seen =
    { $count ->
        [one] Seen on this device on
       *[other] The last addition was seen on this device on
    }
shell-chat-device-close = Got it
shell-chat-device-close-failed = This was not saved, so the line stays. Try again.
shell-chat-device-unread = Pigeon Swarm could not read the changes to the devices of this person’s account. A device may have been removed or added.
shell-chat-not-saved = Not saved on this device
shell-chat-other-devices = Messages that you send from another of your devices are not shown here yet. Messages from before this device was added are not shown either.
shell-chat-waiting = Waiting to send. Pigeon Swarm keeps trying for some days while it is open and unlocked.
shell-chat-waiting-answer = Until this person answers you, only a few messages can go out. The others wait.
shell-chat-same-text-below = The same text is in a message below.
shell-chats-waiting = Waiting to send
shell-chat-paused = This message is paused.
shell-chats-paused = Paused
shell-chat-partly-paused = This message is paused for some of the places where this person uses Pigeon Swarm.
shell-chats-partly-paused = Paused for some places
shell-chats-partly-waiting = Not sent everywhere
shell-chats-partly-no-answer = Not confirmed everywhere
shell-chats-partly-lost = May not have arrived everywhere
shell-chats-no-answer = No confirmation so far
shell-chats-not-known = Not known whether it arrived
shell-chats-not-delivered = Couldn’t send
shell-chats-unsent = Not sent
shell-chats-unsent-beside = Unsent
shell-chats-other-not-saved = Another message wasn’t saved
shell-chat-partly-waiting = Not sent to every place where this person uses Pigeon Swarm. The app keeps trying for some days while it is open and unlocked.
shell-chat-partly-no-answer = No confirmation so far that it arrived in every place where this person uses Pigeon Swarm.
shell-chat-partly-lost = It may not have arrived in every place where this person uses Pigeon Swarm.
shell-chat-partly-lost-more = If you send it again, it may arrive twice.
shell-chat-no-answer = No confirmation so far. This person may have it.
shell-chat-not-known = It is not known whether it arrived.
shell-chat-not-known-above = It is not known whether your messages above this line arrived.
shell-chat-sent = Sent
shell-chat-sending = Sending…
shell-chat-not-delivered = This message couldn’t be sent.
shell-chat-why-expired = It waited too long.
shell-chat-why-contact-gone = This person is no longer your contact.
shell-chat-why-account-sealed = This person’s account is closed.
shell-chat-why-history-gone = The message is no longer on this device.
shell-chat-damaged-title = This conversation cannot be read on this device
shell-chat-damaged-text = Sending is off for this chat.
shell-chat-history-unreadable-title = The messages could not be read
shell-chat-history-unreadable-text = Open the chat again to try once more.
shell-chat-held-note-title = No message from this person on this device yet
shell-chat-held-note-text = Until this person accepts you, your messages arrive as a request, which can be accepted or ignored. You are not told if it is ignored.
shell-chat-held-empty = Say hello.
shell-chat-send-not-sent-title = Not sent.
shell-chat-unsent-text = Pigeon Swarm was locked or closed before this message was sent. It stays on this device until you send it or delete it.
shell-chat-unsent-delete = Delete message
shell-chat-unsent-full-text = Send or delete messages that were not sent, or wait until others go out. Then try again.
shell-chat-unsent-unreadable =
    { $count ->
        [one] 1 message that was not sent cannot be read on this device
       *[other] { $count } messages that were not sent cannot be read on this device
    }
shell-chat-send-not-sent-text = No node took your message. Try again.
shell-chat-send-not-saved-title = The message could not be saved on this device.
shell-chat-send-not-saved-text = It may have been sent. Check the chat before you send it again.
shell-chat-send-unreachable-text = A node that this message needs cannot be reached. Try again.
shell-chat-send-refused-text = A node did not give the answer that this message needs. Try again later.
shell-chat-send-outbox-full-title = Too many messages are waiting to send.
shell-chat-send-outbox-full-text = Wait until some are sent, then try again.
shell-chat-send-unconfirmed-title = Too many earlier messages have no confirmation yet.
shell-chat-send-records-title = This contact’s records did not check out.
shell-chat-nothing-was-sent = Nothing was sent.
shell-chat-send-own-title = That is your own account.
shell-chat-send-device-removed-title = This device was removed from your account.
shell-chat-send-device-removed-text = Nothing can be sent from it any more.
shell-chat-send-paused-title = Sending is paused.
shell-chat-send-paused-text = The keys of this contact changed. Compare the number first.
shell-chat-send-keys-changed-title = The keys of this contact changed.
shell-chat-send-keys-changed-text = Nothing was sent. Compare the number, then try again. Until you do, a new message to this contact cannot wait here to be sent later.
shell-chat-send-no-inbox-text = As far as this device knows, it has no inbox at your node yet, so messages cannot wait here to go out. Try again when Pigeon Swarm is connected.
shell-chat-send-not-accepted-title = You have not accepted this person on this device.
shell-chat-send-not-accepted-text = Nothing was sent. Accept their request or add them as a contact, then try again.
shell-chat-send-not-a-contact-text = Nothing was sent. To write to this person, add them first.
shell-chat-send-no-device-text = This device knows of no device of this person that can get messages now. Try again when Pigeon Swarm is connected.
shell-chat-send-store-failed-text = Pigeon Swarm could not read or write its data on this device. Check that the disk is not full, then try again. If this keeps happening, that data may be damaged.
shell-chat-send-too-long-title = This message is too long.
shell-chat-send-too-long-text = Shorten it, then send.
shell-chat-send-too-long-by =
    { $count ->
        [one] The last character does not fit. Shorten the message, then send.
       *[other] The last { $count } characters do not fit. Shorten the message, then send.
    }
shell-chat-send-empty-title = There is nothing to send.
shell-chat-send-empty-text = Type a message, then send.
shell-chat-send-busy-title = Not sent yet.
shell-chat-send-busy-text = Pigeon Swarm was busy. Try again.
shell-chat-send-not-known-title = It is not known whether this was sent.
shell-chat-send-not-known-text = Your account closed while this was being sent. Quit Pigeon Swarm, open it again and look in this chat before you write the message again.

## The name of another person in a dialog, beside the account number

shell-name-shown-as = Shown as
shell-name-ask = If you’re unsure, call them on a number you already know. Ask them to read out their account number from User settings → My account and compare it with the one shown here.
shell-name-shared-title = Another account here has this name or one like it
shell-name-late-title = Another account with a name like this just appeared. Check the account, then press again.
shell-name-chat-line = Another of your contacts has this name or one like it. Check the account in the chat details before you write, or set an alias there.

## The trust in a contact: the card of a contact just added, the details and the comparison of the number

shell-trust-number-with = Your safety number with this person
shell-trust-same-number = This person must see the same number. Compare it together on a call you trust before you rely on this chat.
shell-trust-send-message = Send a message
shell-trust-chip-verified = Verified
shell-trust-chip-not-verified = Not verified
shell-trust-chip-keys-changed = Keys changed
shell-trust-chip-not-official = Not official
shell-trust-verdict-verified = Verified by you
shell-trust-verdict-not-verified = Not verified yet
shell-trust-keys-changed-title = This person’s key may have been stolen or broken
shell-trust-keys-changed-verified-text = Sending is paused. Talk to this person outside Pigeon Swarm, for example on a call you trust, before you trust this chat. Then compare the number again.
shell-trust-keys-changed-not-verified-text = You can still write, but do not trust this chat until you have talked to this person outside Pigeon Swarm.
shell-trust-keys-changed-cannot-wait-text = Do not trust this chat until you have talked to this person outside Pigeon Swarm.
shell-trust-hold-bar-text = Sending is paused. Talk to this person outside Pigeon Swarm, for example on a call you trust, before you trust this chat.
shell-trust-compare-row-verify = Verify this person
shell-trust-compare-row-verify-line = Compare a number
shell-trust-compare-row-safety-number = Safety number
shell-trust-compare-row-compared-line = You compared it
shell-trust-compare-row-again = Compare the number again
shell-trust-keys-devices = Keys and devices
shell-trust-block = Block this person
shell-trust-block-line = Not possible yet. Deleting a contact does not block them.
shell-trust-delete-line = Removes them from your contacts
shell-trust-compare-title = Compare the number with this person
shell-trust-compare-intro = Ask this person for the safety number in their app. They can read it to you or show it on a call you trust, not in this chat. Type it here.
shell-trust-your-screen = Your screen
shell-trust-where-title = Where do they find it?
shell-trust-where-text = In their chat with you: Chat details, then the row about the number. That chat is there once they have added you or accepted your request. If they do not find it, ask them to add you with your contact card. The two numbers must be the same.
shell-trust-where-seen-as = They may see you as
shell-trust-number-field = Number on their screen
shell-trust-number-help = Twelve groups of five digits. Type them as they show them.
shell-trust-compare = Compare
shell-trust-not-now = Not now
shell-trust-number-loading = Computing the safety number…
shell-trust-verified-done = You verified this person.
shell-trust-mismatch-title = That is not the safety number for you and this person.
shell-trust-mismatch-text = Check each group with this person and type it again. If it still does not match, do not trust this chat and write nothing private in it.
shell-trust-not-a-contact-title = This person is not in your contacts.
shell-trust-not-a-contact-text = Add this person first, then compare numbers.
shell-trust-retry-title = This contact changed while you were checking.
shell-trust-retry-text = Open it again and try once more.
shell-trust-not-changed-title = There is nothing to confirm.
shell-trust-not-changed-text = This person’s key has not changed since you last checked.
shell-trust-number-unclassified-title = The number could not be compared.

## Deleting a contact

shell-delete-title = Delete this contact?
shell-delete-body = This removes the contact from this device, with your chat. This person can still write to you. To write to them again, you have to add them again. You cannot undo this.
shell-delete-cancel = Cancel
shell-delete-confirm = Delete contact
shell-delete-failed-title = The contact was not deleted
shell-delete-failed-text = Nothing was removed. Try again.
shell-delete-not-a-contact-text = This contact is not in your list on this device. Cancel, then check your contacts.
shell-alias-set = Set alias
shell-alias-set-line = Only you see the alias
shell-alias-remove = Remove alias
shell-alias-remove-line = Shows the contact without your alias
shell-alias-field = Alias only you see
shell-alias-help = Only you see this. It changes nothing for anyone else.
shell-alias-chosen-line = Name without your alias
shell-alias-cancel = Cancel
shell-alias-save = Save
shell-alias-saving = Saving the alias…
shell-alias-empty-help = Type an alias to save.
shell-alias-too-long-help = This alias is too long. Use a shorter one.
shell-alias-control-help = An alias cannot hold a tab, a line break or another character that does not print. Remove it and try again.
shell-alias-failed-title = The alias was not saved
shell-alias-failed-text = Nothing was changed. Try again.
shell-alias-remove-failed-title = The alias was not removed
shell-alias-not-a-contact-text = This contact is not in your list on this device. Cancel, then check your contacts.

## The time of a message

shell-time-clock =
    { $hour ->
        [0] 00
        [1] 01
        [2] 02
        [3] 03
        [4] 04
        [5] 05
        [6] 06
        [7] 07
        [8] 08
        [9] 09
       *[other] { $hour }
    }:{ $minute }
shell-time-yesterday = Yesterday
shell-time-weekday-short =
    { $weekday ->
        [1] Mon
        [2] Tue
        [3] Wed
        [4] Thu
        [5] Fri
        [6] Sat
       *[7] Sun
    }
shell-time-date-short =
    { $day } { $month ->
        [1] Jan
        [2] Feb
        [3] Mar
        [4] Apr
        [5] May
        [6] Jun
        [7] Jul
        [8] Aug
        [9] Sep
        [10] Oct
        [11] Nov
       *[12] Dec
    }
shell-time-date-year-short =
    { $day } { $month ->
        [1] Jan
        [2] Feb
        [3] Mar
        [4] Apr
        [5] May
        [6] Jun
        [7] Jul
        [8] Aug
        [9] Sep
        [10] Oct
        [11] Nov
       *[12] Dec
    } { $year }
shell-time-day =
    { $weekday ->
        [1] Monday
        [2] Tuesday
        [3] Wednesday
        [4] Thursday
        [5] Friday
        [6] Saturday
       *[7] Sunday
    }, { $day } { $month ->
        [1] January
        [2] February
        [3] March
        [4] April
        [5] May
        [6] June
        [7] July
        [8] August
        [9] September
        [10] October
        [11] November
       *[12] December
    } { $year }

## The language page

language-menu-heading = User settings
language-menu-language = Language
language-page-title = Language
language-intro = Choose the language of Pigeon Swarm on this device.
language-card = App language
language-english-title = English
language-english-text = Menus, messages and notices in English.
language-spanish-title = Español
language-spanish-text = Menus, messages and notices in Spanish.
language-start = Pigeon Swarm opens in the language of this computer when that is English or Spanish, and in English otherwise. What you choose here replaces it.
language-device = The choice is kept on this device. Each device has its own.
language-not-translated = Your messages are not translated. Only Pigeon Swarm itself changes language.
language-saved-english = Language: English. Saved on this device.
language-saved-spanish = Language: Español. Saved on this device.
language-failed-title = The language was not changed
language-failed-text = Pigeon Swarm could not save your choice, so it keeps the language it had. Try again. If this keeps happening, check that this device has free space.

# The Nodes page of the settings.
shell-nodes-title = Nodes of your account
shell-nodes-intro = Your account belongs to you, not to a node. It can be published on one to four nodes, and today Pigeon Swarm connects through one of them: the entry node.
shell-nodes-entry-title = Entry node
shell-nodes-chip-answered = Answered
shell-nodes-chip-checking = Checking
shell-nodes-chip-not-answering = Not answering
shell-nodes-chip-different = ID did not match
shell-nodes-no-node = This profile has no entry node saved. Use another node as entry to choose one.
shell-nodes-unreadable-title = The saved node cannot be shown
shell-nodes-unreadable-text = Pigeon Swarm could not read the saved node of this account. Choose the node that has your account.
shell-nodes-saved-id = Saved node ID
shell-nodes-answered-id = Node ID that answered
shell-nodes-new-id = New node ID
shell-nodes-copy-saved-id = Copy saved node ID
shell-nodes-copy-answered-id = Copy node ID that answered
shell-nodes-copy-new-id = Copy new node ID
shell-nodes-use-another = Use another node as entry
shell-nodes-others-title = Other nodes of your account
shell-nodes-others-none = Your account is not published on other nodes yet. Using more than one node, so that your account keeps working when one is down, comes later.
shell-nodes-keep = Your account is on one node only. While that node is down, new people cannot find your account and your recovery seed cannot restore it. The messages on this device stay with you.
shell-nodes-switching-title = Switching nodes today
shell-nodes-switching-text = Your account cannot move to another node yet. Before Pigeon Swarm saves a node, it asks that node for your account, so its owner can see that someone asked for it and from which internet address. If you do change node, messages from your contacts can keep going to your old node, which keeps them only for a limited time: switch back to read them. Switching deletes nothing on this device. Pigeon Swarm still checks your old node once at each start, so its owner can see when and from which internet address you start it. After you switch, you can remove the old node on this page.
shell-nodes-saved-title = Saved
shell-nodes-saved-text = Pigeon Swarm connects through this node the next time you unlock it. Messages from your contacts can keep going to your old node, which keeps them only for a limited time: switch back to read them. Nothing on this device is deleted.
shell-nodes-saved-same-text = Pigeon Swarm connects through this node the next time you unlock it. Nothing on this device is deleted.
shell-nodes-change-intro = Type the name and port of the node, for example mynode.example.org:2049. You can also paste the long address that includes the node ID, or choose the address file you were given.
shell-nodes-new-title = New node
shell-nodes-box-help = Letters, digits, hyphens and dots, then a colon and the port.
shell-nodes-box-help-empty = Type or paste the name and port to check the node.
shell-nodes-box-help-full = This address includes the node ID, so Pigeon Swarm checks the node against it.
shell-nodes-check = Check the node
shell-nodes-check-again = Check again
shell-nodes-staying-title = You keep your current node for now
shell-nodes-staying-text = Pigeon Swarm keeps using your current entry node until you save the new one and unlock again. Your account and recovery seed do not change.
shell-nodes-checking-title = Checking the node
shell-nodes-checking-text = Pigeon Swarm is connecting to the node and asking it for its ID. This can take a few seconds.
shell-nodes-save = Save and use this node
shell-nodes-old-messages-title = Messages can keep going to your old node
shell-nodes-old-messages-text = Messages from your contacts can keep going to your old node, which keeps them only for a limited time: switch back to read them. Switching deletes nothing on this device.
shell-nodes-different-title = A different node answered
shell-nodes-different-text = This name answered with a different node ID from the one you saved, so Pigeon Swarm did not use it. The owner may have set the node up again, or someone else may be answering for this name. Ask the owner before you use it.
shell-nodes-banner-title = A different node answered for { $name }
shell-nodes-banner-text = Pigeon Swarm did not use it. Open Settings, Nodes.
shell-nodes-use-new = Use the new node
shell-nodes-use-new-title = Use the new node?
shell-nodes-use-new-text = Only continue if the owner of the node told you that its ID changed. If someone else is answering for this name, they can see when and from which internet address you connect and can hold back your messages. They cannot read them.
shell-nodes-use-new-confirm = The owner told me that the new node ID ends in …{ $name }
shell-nodes-keep-saved = Keep the saved ID
shell-nodes-cancel = Cancel
shell-nodes-listed-title = Other saved nodes
shell-nodes-listed-text = These nodes are saved on this device, and none of them is your entry node. You can remove the ones you do not use.
shell-nodes-listed-locked = You cannot remove a node now, because Pigeon Swarm does not know which one your account uses.
shell-nodes-remove = Remove
shell-nodes-remove-named = Remove { $name }
shell-nodes-remove-title = Remove this node?
shell-nodes-remove-text = From the next start, Pigeon Swarm does not check this node. Your account and the messages on this device do not change. Nothing is deleted on the node.
shell-nodes-remove-seen = The owner of this node may already have seen when and from which internet address you started Pigeon Swarm. Removing it does not undo that.
shell-nodes-remove-again = If your contacts still send messages to this node, you can read them only if you use it again. For that you need its name and port, and you have to compare its ID again.
shell-nodes-remove-keep = Keep the node
shell-nodes-removed-title = Node removed
shell-nodes-removed-text = From the next start, Pigeon Swarm does not check { $name }.
shell-nodes-not-removed-title = The node was not removed
shell-nodes-not-removed-text = Pigeon Swarm could not write the settings file of this profile. Check that the profile folder is yours and closed to other users, then try again.
shell-nodes-full-title = Four nodes are already saved
shell-nodes-full-text = Go back to the list and remove one, then save this one.
shell-nodes-full-locked = Four nodes are already saved on this device. Use one of them.
shell-nodes-not-removed-refused-text = Nothing was changed.
shell-not-built-nodes-file = Choosing the file that holds the address of a node
shell-not-built-nodes-admin = Managing a node you run yourself
shell-not-built-nodes-closed = Saying that a node takes no new accounts, when you choose it as your entry node

# The account and devices pages of the settings.
shell-account-handle-label = Username
shell-account-handle-none = No username published from this device
shell-account-handle-by-name = Anyone can find you by this name
shell-account-handle-full-only = Only people with your full username can find you
shell-account-handle-withdrawn = Not published
shell-account-number-missing = Your account number is not available right now. Lock Pigeon Swarm and unlock it again to see it.

## The last messages in the chat list, on the privacy page

shell-previews-card = Chat list
shell-previews-title = Show the last message of each chat
shell-previews-text = When it is off, the chat list shows names and the number of new messages, but no text and no time.
shell-previews-state = Even with previews off, you’ll see a warning in the list if the last message of a chat may not have arrived.
shell-devices-intro = These devices can use your account. Each one keeps its key in a different way.
shell-devices-loading = Reading your devices
shell-devices-empty = No devices are listed for your account on this device yet.
shell-devices-this-device = This device
shell-devices-fingerprint = Fingerprint
shell-devices-state-standby = Standby
shell-devices-state-revoked = Revoked
shell-devices-state-removed = Removed
shell-devices-remove-here = This app cannot remove this device yet.
shell-devices-remove = Remove
shell-devices-link = Link a device
shell-devices-removal-no-answer = Removing a device is not finished. This device has not been able to change the key of your inbox at your node yet. Until it does, the removed device can still leave messages in this inbox. Pigeon Swarm tries again by itself while it is open.
shell-devices-removal-refused = Removing a device is not finished. Your node did not accept the new key of your inbox. Until it does, the removed device can still leave messages in this inbox. Pigeon Swarm tries again by itself while it is open.
shell-devices-removal-messages = The inbox of this device is new or has changed. Some contacts have not been told yet, so their messages can take longer to arrive. Pigeon Swarm tries again by itself while it is open.
shell-devices-removal-local = Removing a device is not finished. Pigeon Swarm could not read or save data on this device. Check that this device has free space. It tries again by itself while it is open.
shell-devices-not-read-title = Your devices could not be read
shell-devices-store-text = Pigeon Swarm could not read the data kept on this device. Try again. If this keeps happening, check that this device has free space.
shell-device-name-stays = Only the device you are using now keeps a name you give. Your other devices and your contacts do not see it.
shell-device-name-give = Give a name
shell-device-name-change = Change name
shell-device-name-remove = Remove name
shell-device-name-title = Name of the device
shell-device-name-field = Name
shell-device-name-saving = Saving the name…
shell-device-name-empty-help = Type a name to save.
shell-device-name-too-long-help = This name is too long. Use a shorter one.
shell-device-name-control-help = A name cannot hold a tab, a line break or another character that does not print. Remove it and try again.
shell-device-name-failed-title = The name was not saved
shell-device-name-failed-text = Nothing was changed. Try again.
shell-device-name-remove-failed-title = The name was not removed
shell-device-name-not-listed-text = The device is not in the list any more. Open another page, then come back to this one.
shell-not-built-link-device = Linking a new device
shell-not-built-remove-device = Removing a device

## The accessibility page of the settings

shell-accessibility-title = Accessibility
shell-accessibility-card = Name and avatar in a chat
shell-accessibility-intro = Choose where they stand when one person sends several messages in a row.
shell-accessibility-each-title = At every message
shell-accessibility-each-text = Over each message, with its time.
shell-accessibility-first-title = At the first message
shell-accessibility-first-text = Over the first message of the group, with its time.
shell-accessibility-last-title = At the last message
shell-accessibility-last-text = Under the last message of the group, with its time.
shell-accessibility-group = A message from another person, another day or a notice in between starts a new group.
shell-accessibility-reader = A screen reader says the name at every message, whatever you choose.
