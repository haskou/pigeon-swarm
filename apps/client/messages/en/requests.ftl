# SPDX-License-Identifier: AGPL-3.0-only
# The words of the message requests: the list, one request and its answers.

## The entry in the side column

requests-entry = Message requests
requests-entry-none = None
requests-entry-count =
    { $count ->
        [one] 1 waiting
       *[other] { $count } waiting
    }

## The list

requests-intro = These people are not in your contacts. The sender is not confirmed.
requests-intro-compared = These people are not in your contacts.
requests-no-notify = You get no notification for requests. Look here when you want to.
requests-loading = Loading the requests…
requests-list-failed-title = The requests could not be read
requests-list-failed-text = Try again. If this keeps happening, close Pigeon Swarm and start it again.
requests-not-readable =
    { $count ->
        [one] 1 request cannot be read on this device
       *[other] { $count } requests cannot be read on this device
    }
requests-delete-unreadable = Delete what cannot be read
requests-empty-title = No message requests
requests-empty-text = When someone you have not added writes to you first, a request may appear here. You get no notification.
requests-empty-refusing = You refuse requests from people you have not added. You can change that in the privacy settings.
requests-delete-all = Delete all
requests-privacy-hint = You can refuse requests from people you have not added.
requests-privacy-link = Privacy settings

## One request

requests-no-name = No name
requests-name-note = The sender chose this name.
requests-account-label = Account
requests-received-today = Received today,
requests-received-yesterday = Received yesterday,
requests-received-on = Received on
requests-not-confirmed = Not confirmed
requests-compared = Number compared
requests-first-message = First message
requests-message-note = This text is from an unconfirmed sender. It is shown as plain text: links do not open and nothing is loaded.
requests-messages-many = { $count } messages, oldest first
requests-messages-note-many = These texts are from an unconfirmed sender. They are shown as plain text: links do not open and nothing is loaded.
requests-message-not-checked = Pigeon Swarm has not checked yet that the device that sent this still belongs to this person. It does that when you accept. Links do not open and nothing is loaded.
requests-no-text = This request has no message.
requests-not-kept = Some messages of this request were not kept on this device.
requests-texts-not-read = The messages of this request could not be read. Try again, or delete the request. You can accept it once they can be read.
requests-matched-title = The numbers match.
requests-matched-text = You compared the number and it matched. This account belongs to the person you compared it with.
requests-keys-title = The key of this account may have been stolen or broken
requests-keys-text = Talk to the sender outside Pigeon Swarm, for example on a call you trust, and compare the number before you accept.
requests-keys-wait = You can accept once the numbers match.
requests-accept = Accept
requests-accept-hint = Accepting adds this person to your contacts and lets them message you. You can’t undo this decision.
requests-delete = Delete
requests-delete-hint = Deleting removes the request and what this device kept of it. We do not tell the person. They can write again, and a new request may appear.
requests-gone-title = This request is no longer in the list.
requests-gone-text = The list changed while you had it open.

## The comparison of the number

requests-compare-title = Compare the number with the sender
requests-compare-intro = Ask the sender for the safety number in their app. They can read it to you or show it on a call you trust, not in a message. Type it here.
requests-compare-number = Your safety number with the sender
requests-compare-mismatch-title = That is not the safety number for you and the sender.
requests-compare-mismatch-text = Check each group with them and type it again. If it still does not match, do not accept this request.
requests-compare-changed-title = This request changed while you were checking.
requests-compare-changed-text = Open it again and compare the number once more.
requests-compare-nothing-text = The key of this account is not marked as changed.

## Accepting a request

requests-accept-title = Accept this request?
requests-accept-body = It’s not confirmed who sent this request. Accepting adds them to your contacts and lets them message you. You can’t undo this decision.
requests-accept-confirm = Accept and add
requests-accepting = Accepting the request…
requests-accepted = Added to your contacts. Their messages are now in the chat.
requests-accepted-no-text = Added to your contacts.
requests-accepted-no-reply = The automatic reply to them was not sent. It can go with the next message you write to them.
requests-accepted-removed =
    { $count ->
        [one] 1 message from a device the person has since removed was deleted.
       *[other] { $count } messages from a device the person has since removed were deleted.
    }
requests-accept-failed-title = The request was not accepted.
requests-accept-failed-refused = Your node did not allow it. Try again later.
requests-accept-failed-records = The records of this account did not check out. You can try again later. If it happens again, do not accept this request.
requests-accept-failed-keys = The key of this account may have been stolen or broken. Cancel, then compare the number.
requests-accept-failed-other = Try again. If this keeps happening, close Pigeon Swarm and start it again.

## Deleting one request, or many

requests-delete-title = Delete this request?
requests-delete-body = This removes the request and what this device kept of it. We do not tell the person. They can write again, and a new request may appear.
requests-delete-all-title =
    { $count ->
        [one] Delete 1 request?
       *[other] Delete { $count } requests?
    }
requests-delete-all-body =
    { $count ->
        [one] This removes the request and what this device kept of it. We do not tell the person. They can write again, and a new request may appear. A request that arrives while you decide is not deleted.
       *[other] This removes the requests and what this device kept of them. We do not tell anyone. Those people can write again, and new requests may appear. A request that arrives while you decide is not deleted.
    }
requests-delete-unreadable-title =
    { $count ->
        [one] Delete 1 request that cannot be read?
       *[other] Delete { $count } requests that cannot be read?
    }
requests-delete-unreadable-body =
    { $count ->
        [one] You cannot see here who sent it. This removes the request and what this device kept of it. We do not tell the person. They can write again, and a new request may appear.
       *[other] You cannot see here who sent them. This removes the requests and what this device kept of them. We do not tell anyone. Those people can write again, and new requests may appear.
    }
requests-deleted = Request deleted.
requests-deleted-many =
    { $count ->
        [one] 1 request deleted.
       *[other] { $count } requests deleted.
    }
requests-delete-rest-title =
    { $count ->
        [one] 1 could not be deleted
       *[other] { $count } could not be deleted
    }
requests-delete-rest-text =
    { $count ->
        [one] This device cannot read it, so it was not deleted.
       *[other] This device cannot read them, so they were not deleted.
    }
requests-delete-failed-title = Nothing was deleted.
requests-delete-failed-unreadable = This device cannot read this request.
requests-delete-failed-history = The history stored on this device could not be checked.
requests-delete-failed-other = Try again. If this keeps happening, close Pigeon Swarm and start it again.

## The setting that refuses strangers, on the privacy page

requests-setting-intro = Choose who can send you a first message.
requests-setting-card = Message requests
requests-setting-title = Refuse requests from people you have not added
requests-setting-text = When it is on, first messages from people you have not added are dropped. You cannot get them back.
requests-setting-off = Off
requests-setting-on = On
requests-setting-added = People you added on this device can still write to you.
requests-setting-dropped-too = When it is on, first messages from a person you accepted only on another of your devices, or from a contact you deleted, can be dropped too. This device does not tell you.
requests-setting-list = Requests already in the list stay until you accept or delete them.
requests-setting-device = This setting applies to this device.
requests-setting-not-block = It is not a block of one person. It affects everyone you have not added, and people you deleted.
requests-setting-on-note = Messages dropped now are gone. If you want to hear from someone, add that person first.
requests-setting-not-read = This setting could not be read. Until you choose again, first messages from people you have not added may be dropped.
requests-setting-not-saved = The setting was not saved.
