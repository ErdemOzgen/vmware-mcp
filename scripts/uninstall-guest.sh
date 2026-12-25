#!/bin/sh
# Explicit guest helper removal on Linux. Dry-run unless --yes is passed.
set -eu
umask 077

CONFIRM=0
GUEST_DIR="${HOME}/.vmcontrol-guest"
STAGING_DIR="${HOME}/.vmcontrol-stage"

usage() {
    cat <<'EOF'
Usage: ./scripts/uninstall-guest.sh [--guest-dir PATH] [--staging-dir PATH] [--yes]

Removes the guest-only virtual environment (.venv), guest enrollment credentials,
and guest staging directory inside the VM. Dry-run by default; pass --yes to delete.
EOF
}

while test "$#" -gt 0; do
    case "$1" in
        --yes) CONFIRM=1; shift ;;
        --guest-dir)
            test "$#" -ge 2 || { usage >&2; exit 2; }
            GUEST_DIR="$2"; shift 2 ;;
        --staging-dir)
            test "$#" -ge 2 || { usage >&2; exit 2; }
            STAGING_DIR="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

if test "$(id -u)" = 0; then
    echo "Run as the dedicated non-root guest user, not root." >&2
    exit 2
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENV_DIR="${REPO_ROOT}/.venv"

safe_path() {
    case "$1" in
        ""|"/"|"$HOME")
            echo "Refusing unsafe removal path: $1" >&2
            exit 2 ;;
        /*) ;;
        *)
            echo "Require an absolute path: $1" >&2
            exit 2 ;;
    esac
    if test -L "$1"; then
        echo "Refusing to follow symlink: $1" >&2
        exit 2
    fi
}

safe_path "$VENV_DIR"
safe_path "$GUEST_DIR"
safe_path "$STAGING_DIR"

echo "Stop any running guest_drivers helper terminal with Ctrl+C before removing files."
for target in "$VENV_DIR" "$GUEST_DIR" "$STAGING_DIR"; do
    if test -e "$target"; then
        if test "$CONFIRM" = 1; then
            rm -rf -- "$target"
            printf 'Removed %s\n' "$target"
        else
            printf '[dry-run] Would remove %s\n' "$target"
        fi
    else
        printf 'Not present: %s\n' "$target"
    fi
done

if test "$CONFIRM" != 1; then
    echo "Dry-run complete. Re-run with --yes to delete the listed paths."
fi

cat <<'EOF'

Remaining manual cleanup and host credential revocation:
1. On the host: run `vmcontrol pause <vm_id>` or `vmcontrol stop`.
2. On the host: remove this target's `helper` entry and grants from `~/.vmcontrol/policy.json`,
   delete `~/.vmcontrol/pair-<name>/`, and restart any running MCP processes.
3. Inside the guest: remove any helper firewall rule, delete the guest-only checkout when
   no longer needed, and (if configured) remove `/etc/udev/rules.d/99-vmcontrol-dmi.rules`
   with `udevadm control --reload-rules`.
EOF
