#!/bin/sh
# Run only in the dedicated Linux X11 guest account. No login service is created.
set -eu
umask 077
cd "$(dirname "$0")/.."
test "$#" = 1 && test -n "$1" || {
    echo "Pass the explicitly verified guest BIOS UUID." >&2
    exit 2
}
if test "$(id -u)" = 0; then
    echo "Only a non-root VMware guest user may install this helper." >&2
    exit 2
fi
if ! test -r /sys/class/dmi/id/sys_vendor; then
    echo "Cannot read /sys/class/dmi/id/sys_vendor inside this guest." >&2
    exit 2
fi
if ! test -r /sys/class/dmi/id/product_uuid; then
    echo "Cannot read /sys/class/dmi/id/product_uuid as this non-root user. Grant 0440 group-read access (see docs/enrollment.md udev rule) before installing." >&2
    exit 2
fi
vendor="$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/sys_vendor)"
actual_uuid="$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid)"
expected_uuid="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
case "$vendor" in
    'vmware, inc.'|'vmware, inc'|'vmware') ;;
    *)
        echo "Only a verified VMware guest may install this helper." >&2
        exit 2
        ;;
esac
if test "$actual_uuid" != "$expected_uuid" || test "$actual_uuid" = "00000000-0000-0000-0000-000000000000"; then
    echo "Guest BIOS UUID does not match the explicitly supplied UUID." >&2
    exit 2
fi
if test "${XDG_SESSION_TYPE-}" != x11 || test -n "${WAYLAND_DISPLAY-}" || test -z "${DISPLAY-}" || test -n "${SSH_CONNECTION-}"; then
    echo "Use a local native guest X11 login (Wayland, XWayland and SSH sessions are refused)." >&2
    exit 2
fi
command -v uv >/dev/null || {
    echo "Install uv inside the guest from docs.astral.sh first." >&2
    exit 2
}
test -x /usr/bin/python3.12 || {
    echo "Install system /usr/bin/python3.12 with GI/AT-SPI packages first (see docs/drivers.md)." >&2
    exit 2
}
/usr/bin/python3.12 -c 'from gi.repository import Gio; import gi; gi.require_version("Atspi","2.0"); from gi.repository import Atspi'
if test -d .venv; then
    if ! grep -Eq '^[[:space:]]*include-system-site-packages[[:space:]]*=[[:space:]]*true[[:space:]]*$' .venv/pyvenv.cfg 2>/dev/null; then
        echo "Existing .venv lacks --system-site-packages. Remove .venv and rerun this script." >&2
        exit 2
    fi
else
    uv venv --python /usr/bin/python3.12 --system-site-packages
fi
uv sync --frozen --no-dev --extra guest --python /usr/bin/python3.12
.venv/bin/python -c 'import gi, Xlib'
echo 'Guest dependencies ready. See docs/enrollment.md to run the helper explicitly.'
