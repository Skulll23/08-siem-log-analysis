#!/usr/bin/env sh
set -eu
python -m uvicorn log_forge_siem.main:app --host "${LOG_FORGE_HOST:-127.0.0.1}" --port "${LOG_FORGE_PORT:-8007}"

