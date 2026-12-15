#!/bin/sh
cd "$(dirname "$0")"
exec python3 install_all_tools.py "$@"
