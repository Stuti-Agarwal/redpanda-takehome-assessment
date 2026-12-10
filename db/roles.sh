#!/bin/sh
# Runs once, after schema.sql, when Postgres initialises an empty data directory.
# Gives the three least-privilege roles a login and a password taken from the environment,
# so no credential is ever written in a file that is committed.
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v connect_pw="$CONNECT_DB_PASSWORD" -v worker_pw="$WORKER_DB_PASSWORD" -v api_pw="$API_DB_PASSWORD" <<'SQL'
ALTER ROLE connect_rw LOGIN PASSWORD :'connect_pw';
ALTER ROLE worker_ro  LOGIN PASSWORD :'worker_pw';
ALTER ROLE api_ro     LOGIN PASSWORD :'api_pw';
SQL
