#!/bin/sh
# Template for one-time Linux disposable guest preparation inside the VM.
# Does not install any persistent helper daemon. Run explicitly as root only inside the enrolled VM.
set -eu

EXPECTED_UUID="$(printf '%s' '__UUID__' | tr '[:upper:]' '[:lower:]')"
GUEST_IP='__GUEST_IP__'
HOST_IP='__HOST_IP__'
PORT='__PORT__'
PACKAGES='__PACKAGES__'
GUEST_GROUP="${1-}"

if test "$(id -u)" != 0; then
    echo "Run setup.sh as root inside the disposable Linux guest with the guest user's group name as arg 1." >&2
    exit 2
fi
test -n "$GUEST_GROUP" || {
    echo "Pass the dedicated low-privilege guest user's primary group name (e.g. ./setup.sh lab)." >&2
    exit 2
}
vendor="$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/sys_vendor)"
actual_uuid="$(tr '[:upper:]' '[:lower:]' < /sys/class/dmi/id/product_uuid)"
case "$vendor" in
    'vmware, inc.'|'vmware, inc'|'vmware') ;;
    *) echo "Only the verified VMware guest may run this setup." >&2; exit 2 ;;
esac
test "$actual_uuid" = "$EXPECTED_UUID" || {
    echo "Guest BIOS UUID mismatch." >&2
    exit 2
}

# Grant read-only DMI product_uuid access only to the dedicated guest group.
chgrp "$GUEST_GROUP" /sys/class/dmi/id/product_uuid
chmod 0440 /sys/class/dmi/id/product_uuid

printf 'DMI product_uuid group-read granted for %s.\n' "$GUEST_GROUP"
printf 'Configure host-only address %s/24 and allow TCP %s only from %s.\n' "$GUEST_IP" "$PORT" "$HOST_IP"
if test -n "$PACKAGES"; then
    printf 'Staged package list: %s\n' "$PACKAGES"
fi
echo 'Then switch to the unprivileged X11 desktop session and run runtime/start.sh interactively.'
