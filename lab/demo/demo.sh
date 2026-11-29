#!/bin/sh
# LAB ONLY: MCP Bulwark's one-command demo (spec 008 AC-1). It runs eight attacks
# against intentionally malicious, harmless lab servers: directly, then through
# Bulwark. No network, no Docker. Run it from the unpacked demo archive.
set -eu
cd "$(dirname "$0")"
BULWARK_LAB=1 exec ./bulwark-lab demo --bulwark ./bulwark --root . "$@"
