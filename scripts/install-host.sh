#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")/.."
if command -v uv >/dev/null; then
    if ! command -v python3.12 >/dev/null && test -x .tools/python/bin/python3.12; then
        uv sync --frozen --extra vsphere --python "$PWD/.tools/python/bin/python3.12"
    else
        uv sync --frozen --extra vsphere --python 3.12
    fi
elif test -x .tools/uv && test -x .tools/python/bin/python3.12; then
    .tools/uv sync --frozen --extra vsphere --python "$PWD/.tools/python/bin/python3.12"
else
    echo "Install uv from docs.astral.sh first." >&2
    exit 2
fi
.venv/bin/vmcontrol doctor
printf 'Installed host executable at %s/.venv/bin/vmcontrol\n' "$(pwd)"
