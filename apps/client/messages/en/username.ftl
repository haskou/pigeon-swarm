# SPDX-License-Identifier: AGPL-3.0-only
# The words of the page of the own username: the page, its two questions, how a
# change ended, and what is said of each fault.

## The page

username-title = Your username
username-intro = People use it to find you and to add you. It does not give anyone access to your account.
username-full-label = Your full username
username-full-text = The second part comes from your account. It is extremely hard for anyone else to get this same full username, but only the safety number proves who someone is.
username-rule = People who already added you keep you as a contact when you change it. You can change it once every 24 hours.
username-by-name-text = Anyone who searches for this name can find you.
username-chip-waiting = Waiting for your node
username-save = Save and publish
username-publish = Publish
username-loading = Reading your username
username-not-read-title = Your username could not be read

## What a screen reader says for the marks of a username

username-spoken-hash = number sign
username-spoken-dot = dot
username-spoken-underscore = underscore

## A change that is sent, and how it ended

username-sending-title = Sending the change to your node
username-sending-text = Pigeon Swarm is signing your username and sending it. This can take a few seconds.
username-published-title = Your username is published
username-published-by-name-text = People who use your node can now find you by the name { $name }.
username-published-full-text = People who use your node and have your full username can now find you.
username-keep-text = Only this device renews it, while Pigeon Swarm is open and unlocked. Open the app here at least once every four weeks. If you do not, people may stop finding you until you open it again.
username-renamed-title = Your username is now { $name }
username-renamed-text = People can no longer add you with your old username, so give them the new one. Your contacts stay.
username-withdrawn-title = Your username is no longer published

## The two questions

username-withdraw-title = Stop publishing { $name }?
username-withdraw-text = People will no longer find you by this username. Your contacts and chats stay. You can publish it again later if your node has room for the name.
username-withdraw-note = For about 90 days, someone who looks up this username may still see that it was yours and that you withdrew it.
username-withdraw-keep = Keep it published
username-withdraw-confirm = Stop publishing
username-rename-title = Change your username to { $name }?
username-rename-text = First { $name } is withdrawn, then the new username is published. If your node refuses the new one, people may not find you until you publish again.
username-rename-note = For about 90 days, someone who looks up your old username may still see that it was yours and that you withdrew it. The second part of your full username stays the same. Your contacts stay. You can change your username again after 24 hours.
username-rename-confirm = Change username

## What the node has not confirmed

username-waiting-title = Your node has not confirmed this yet
username-waiting-text = Until it does, what people find may differ from what you chose. Pigeon Swarm sends it again by itself while it is open and unlocked. If you were changing your username, open this page again later: the new one may not be published yet.
username-renewing-title = Your username is being renewed
username-renewing-text = Until your node confirms it, people may not find you by it. This happens by itself while Pigeon Swarm is open.
username-renew-refused-title = Your username was not renewed
username-renew-refused-text = Your node did not take it again, so people may no longer find you by it. Choose who can find you to publish it again.

## A name that breaks a rule

username-too-short-help = Use at least 3 characters.
username-too-long-help = Use 24 characters or fewer.
username-character-help = Use only the letters a to z, numbers, dot and underscore.
username-first-letter-help = Start with a letter from a to z.
username-ends-help = Do not end with a dot or an underscore.
username-separators-help = Put a letter or a number between two dots or underscores.
username-email-help = A username cannot be an email address. Choose a name without @.
username-phone-help = Use 6 digits or fewer, so that nobody takes your username for a phone number.
username-reserved-help = That name is kept for Pigeon Swarm. Choose another one.
username-too-soon-title = Try again later
username-too-soon-text =
    { $count ->
        [one] Your last username was published less than 24 hours ago. You can change it in about { $count } hour. This change was not made.
       *[other] Your last username was published less than 24 hours ago. You can change it in about { $count } hours. This change was not made.
    }

## A change the node did not take

username-refused-title = This change did not finish
username-key-full-title = There is no room left for this name
username-key-full-text = Your node cannot list one more account named { $name }. Choose another name, or let people find you only with your full username. Your full username may already be published.
username-choose-another = Choose another name
username-account-cap-title = Your account has no room for another change
username-account-cap-text = Your node keeps a limited number of usernames for each account. Old ones keep their place for about 90 days, even after you withdraw them. Try again in a few weeks. People can still add you with your contact card.
username-network-full-title = Your node has no room for more usernames right now
username-network-full-text = It cannot store more usernames at the moment. Try again later.
username-node-limit-title = Your node cannot take more accounts
username-node-limit-text = It has reached its limit of accounts. Ask the owner of the node to raise it.
username-not-admitted-title = Your node did not take this change
username-not-admitted-text = Your node takes no new accounts now, or it does not serve this network. The name you chose is not the reason. Ask the owner of the node. Your full username may already be published.
username-name-kept-title = Your node does not allow this name
username-name-kept-text = Nobody can publish { $name } on this node now. Choose another name.
username-withdraw-kept-title = Your username may still be found
username-withdraw-kept-text = Your node did not take back { $name }, because it does not allow this name now. People may still find you by it for up to about 90 days. Ask the owner of the node.
username-not-accepted-title = Your node did not accept your username
username-not-accepted-text = Something in the change did not pass the checks of your node. Try again. If that does not help, ask the owner of the node. Part of the change may already be published.
username-time-refused-text = Check that the date and time on this device are right, then try again. If that does not help, ask the owner of the node. Part of the change may already be published.
username-newer-held-title = Your node has a newer version
username-newer-held-text = Another of your devices may have changed your username, or the date or time on this device is wrong. Check both, then try again. Part of the change may already be published.
username-rename-stopped-title = Your new username was not accepted
username-rename-stopped-text = { $name } is withdrawn, and your node did not take all of the new username. People may not find you until you publish again.
username-take-back = Take { $name } back

## Any other fault

username-none-title = This device has no published username to change
username-none-text = Type a username, choose who can find you, and publish it.
username-store-title = This device could not keep the change
username-store-text = It is not known whether the change is complete. If the disk is full, free some space. Then open this page again.
username-busy-title = Your username was not changed
username-busy-text = Pigeon Swarm was busy and did not send the change. Wait a moment, then try again.
username-unclassified-title = Something went wrong
username-unclassified-text = It is not known whether your username changed. Open this page again to see it, then try again.
