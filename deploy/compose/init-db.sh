#!/bin/sh
# Sourced once by the PostgreSQL entrypoint on a new volume.
NIDS_PASSWORD=$(cat /run/secrets/db_password)
export NIDS_PASSWORD
psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres <<'SQL'
\getenv pass NIDS_PASSWORD
CREATE ROLE nids LOGIN PASSWORD :'pass';
CREATE DATABASE nids OWNER nids;
SQL
unset NIDS_PASSWORD
