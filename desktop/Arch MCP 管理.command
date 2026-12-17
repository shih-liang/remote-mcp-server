#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
exec .venv/bin/python remote_shell_mcp.py --admin
