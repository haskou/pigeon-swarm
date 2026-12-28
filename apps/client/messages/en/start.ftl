# SPDX-License-Identifier: AGPL-3.0-only
# The words of the window of a start that was refused. $name is the path the
# sentence is about.

start-refusal-in-use = Pigeon Swarm is already running with this profile folder: { $name }. Use the window that is open. If you see none, wait a moment and open the app again.
start-refusal-lock-broken = Pigeon Swarm could not use the file client.lock in { $name }. No account was opened. Check that the disk is not full or read-only and that the file is yours.
start-refusal-not-private = Pigeon Swarm did not open the profile folder, because another user of this computer may be able to read or change { $name }. No account was opened. Use a private folder of your own, or ask the person who manages this computer.
start-refusal-access-not-checked = Pigeon Swarm did not open the profile folder, because it could not check who has access to { $name }. No account was opened. Use a private folder of your own, or ask the person who manages this computer.
start-refusal-second-name = Pigeon Swarm did not open the profile folder, because a file in it has a second name on this disk: { $name }. A copy or backup program can make one, and so can a person who had access to the folder. No account was opened. Do not delete the file: your account may need it. Close every other program that uses this folder, then open the app again.
start-refusal-leftover = Pigeon Swarm could not remove a temporary file that an earlier setup left in the profile folder: { $name }. No account was opened. Check that the disk and the folder are not read-only, then open the app again.
start-refusal-link-or-file = There is a link or a file where the profile folder should be: { $name }. Pigeon Swarm does not follow it. No account was opened.
start-refusal-no-access = Pigeon Swarm could not make or open the profile folder: { $name }. No account was opened. Check that its disk is connected and not full.
start-refusal-no-base = The system gave no usable place for the profile folder. If XDG_DATA_HOME is set, it must be a full path. No account was opened.
start-refusal-settings = The file settings.toml in { $name } cannot be used. Pigeon Swarm did not change it. No account was opened. Correct it, then open the app again.
start-refusal-sandbox = Pigeon Swarm cannot start on this computer. The part that draws its window runs only in a sandbox, which limits what that part can reach. This system does not allow the sandbox, or a program it needs is missing. No account was opened and nothing was changed. Ask the person who manages this computer to install bubblewrap and xdg-dbus-proxy, and to allow bubblewrap to make user namespaces.
