#!/usr/bin/env bash
# Standalone launcher. Creates a local venv on first run.
cd "$(dirname "$0")"
set -a; [ -f ./.intienv ] && . ./.intienv; set +a
if [ ! -x ./venv/bin/python ]; then
  python3 -m venv venv
  ./venv/bin/pip install -q -r requirements.txt
fi
exec ./venv/bin/python server.py
