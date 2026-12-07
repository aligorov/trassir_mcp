SELECT 'CREATE ROLE trassir_mcp LOGIN'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'trassir_mcp') \gexec
SELECT 'CREATE ROLE trassir_admin LOGIN'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'trassir_admin') \gexec
SELECT 'CREATE DATABASE trassir_mcp OWNER postgres'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'trassir_mcp') \gexec

\connect trassir_mcp
CREATE SCHEMA IF NOT EXISTS trassir_bootstrap AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA trassir_bootstrap FROM PUBLIC;
CREATE TABLE IF NOT EXISTS trassir_bootstrap.migrations (
    filename text PRIMARY KEY,
    sha256 text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);
