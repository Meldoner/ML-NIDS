#!/bin/sh
set -eu
if [ -n "${PGPASSWORD_FILE:-}" ]; then
    PGPASSWORD=$(cat "$PGPASSWORD_FILE")
    export PGPASSWORD
fi
for file in /migrations/*.sql; do
    psql -X -w -v ON_ERROR_STOP=1 -f "$file"
done
