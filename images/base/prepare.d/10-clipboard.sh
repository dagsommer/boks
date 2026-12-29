#!/bin/sh
# Start the clipboard server Copilot CLI reads images from; see wayland-clip/main.go.
#
# It stays running after this script exits, detached from it, and is reaped by tini when the
# sandbox ends. Starting it when nothing will ask costs a few megabytes and a socket in /tmp,
# and it reaches the host only when an agent pastes and the sandbox has --clipboard-image.
set -u
command -v boks-wayland-clip >/dev/null 2>&1 || exit 0
[ -S "${WAYLAND_DISPLAY:-}" ] && exit 0
setsid boks-wayland-clip >/dev/null 2>&1 </dev/null &
exit 0
