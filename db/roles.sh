#!/bin/sh
# Cluster-level setup, run by the db-roles service as the superuser before every start: the four roles and their passwords from the environment.
# migrator owns the schema and is the only role that may change it; connect_rw, worker_ro and api_ro get their table grants from the migrations.
# Safe to repeat: it creates what is missing, resets the passwords, and hands a schema built by the old first-start script over to migrator.
set -eu

psql -v ON_ERROR_STOP=1 \
  -v migrate_pw="$MIGRATE_DB_PASSWORD" -v connect_pw="$CONNECT_DB_PASSWORD" \
  -v worker_pw="$WORKER_DB_PASSWORD" -v api_pw="$API_DB_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE %I', r)
FROM unnest(ARRAY['migrator', 'connect_rw', 'worker_ro', 'api_ro']) AS r
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) \gexec

-- Passwords come from the environment, so no credential is in a committed file.
ALTER ROLE migrator   LOGIN PASSWORD :'migrate_pw';
ALTER ROLE connect_rw LOGIN PASSWORD :'connect_pw';
ALTER ROLE worker_ro  LOGIN PASSWORD :'worker_pw';
ALTER ROLE api_ro     LOGIN PASSWORD :'api_pw';

-- migrator owns the schema and everything in it, which is what lets it
-- create, alter and grant without being a superuser.
ALTER SCHEMA public OWNER TO migrator;
SELECT format('ALTER TABLE public.%I OWNER TO migrator', tablename)
FROM pg_tables WHERE schemaname = 'public' AND tableowner <> 'migrator' \gexec
SELECT format('ALTER FUNCTION %s OWNER TO migrator', p.oid::regprocedure)
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public' AND p.proowner <> 'migrator'::regrole \gexec
SQL
