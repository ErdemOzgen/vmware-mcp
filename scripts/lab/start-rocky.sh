#!/bin/sh
# Foreground launcher for the enrolled Linux X11 disposable guest helper. No startup service.
set -eu
umask 077

if test "$(id -u)" = 0; then
    echo "Run as the dedicated non-root X11 guest user." >&2
    exit 2
fi
if test "${XDG_SESSION_TYPE-}" != x11 || test -n "${WAYLAND_DISPLAY-}" || test -z "${DISPLAY-}" || test -n "${SSH_CONNECTION-}"; then
    echo "Use a local native guest X11 login." >&2
    exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if test -d "${SCRIPT_DIR}/lib"; then
    PYTHONPATH="${SCRIPT_DIR}:${SCRIPT_DIR}/lib"
else
    PYTHONPATH="${SCRIPT_DIR}"
fi
export PYTHONPATH
exec /usr/bin/python3.12 "${SCRIPT_DIR}/guest_start.py" "$@"
