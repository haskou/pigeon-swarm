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
requests-empty-title = No message requests
requests-empty-text = When someone you have not added writes to you first, a request may appear here. You get no notification.
requests-delete-all = Delete all

## One request

requests-no-name = No name
requests-name-note = The sender chose this name.
requests-account-label = Account
requests-received-today = Received today,
requests-received-yesterday = Received yesterday,
requests-received-on = Received on
requests-not-confirmed = Not confirmed
requests-compared = Number compared
requests-matched-title = The numbers match.
requests-matched-text = You compared the number and it matched. This account belongs to the person you compared it with.
requests-keys-title = The key of this account may have been stolen or broken
requests-keys-text = Talk to the sender outside Pigeon Swarm, for example on a call you trust, and compare the number before you accept.
requests-keys-wait = You can accept once the numbers match.
requests-accept = Accept
requests-accept-hint = If you accept, this person can write to you and is added to your contacts. You cannot undo this.
requests-delete = Delete
requests-delete-hint = Deleting removes the request and what this device kept of it. We do not tell the person. They can write again, and a new request may appear.
requests-gone-title = This request is no longer in the list.
requests-gone-text = The list changed while you had it open.

## The comparison of the number

requests-compare-title = Compare the number with the sender
requests-compare-intro = Ask the sender for the safety number in their app. They can read it to you or show it on a call you trust, not in a message. Type it here.
requests-compare-number = Your safety number with the sender
requests-compare-mismatch-title = That is not the number for you and the sender.
requests-compare-mismatch-text = Check each group with them and type it again. If it still does not match, do not accept this request.
requests-compare-changed-title = This request changed while you were checking.
requests-compare-changed-text = Open it again and compare the number once more.
requests-compare-nothing-text = The key of this account is not marked as changed.

## Accepting a request

requests-accept-title = Accept this request?
requests-accept-body = The sender is not confirmed. If you accept, this person can write to you and is added to your contacts. You cannot undo this.
requests-accept-confirm = Accept and add
requests-accepting = Accepting the request…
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

## Deleting one request, or all of them

requests-delete-title = Delete this request?
requests-delete-body = This removes the request and what this device kept of it. We do not tell the person. They can write again, and a new request may appear.
requests-delete-all-title =
    { $count ->
        [one] Delete the request?
       *[other] Delete all { $count } requests?
    }
requests-delete-all-body =
    { $count ->
        [one] This removes the request in the list and what this device kept of it. We do not tell the person. They can write again, and a new request may appear.
       *[other] This removes every request in the list and what this device kept of them. We do not tell anyone. Those people can write again, and new requests may appear.
    }
requests-deleted = Request deleted.
requests-deleted-all = All requests deleted.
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
requests-delete-failed-other = Try again. If this keeps happening, close Pigeon Swarm and start it again.

## The part that is not built yet

requests-not-built-texts = The messages of a request
