#!/bin/sh
# Start Poseidon's Trident. All the work happens in start.py.
cd "$(dirname "$0")" || exit 1
exec python3 start.py "$@"
