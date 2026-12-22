# SPDX-License-Identifier: AGPL-3.0-only
# The words of the window of a start that was refused. $name is the path the
# sentence is about.

start-refusal-in-use = Pigeon Swarm is already running with this profile folder: { $name }. Use the window that is open. If you see none, wait a moment and open the app again.
start-refusal-lock-broken = Pigeon Swarm could not use the file client.lock in { $name }. No account was opened. Check that the disk is not full or read-only and that the file is yours.
start-refusal-not-private = Pigeon Swarm did not open the profile folder, because another user of this computer may be able to read or change { $name }. No account was opened. Remove that access, then open the app again.
start-refusal-link-or-file = There is a link or a file where the profile folder should be: { $name }. Pigeon Swarm does not follow it. No account was opened.
start-refusal-no-access = Pigeon Swarm could not make or open the profile folder: { $name }. No account was opened. Check that its disk is connected and not full.
start-refusal-no-base = The system gave no usable place for the profile folder. If XDG_DATA_HOME is set, it must be a full path. No account was opened.
start-refusal-settings = The file settings.toml in { $name } cannot be used. Pigeon Swarm did not change it. No account was opened. Correct it, then open the app again.
