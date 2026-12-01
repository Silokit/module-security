-- Sliding-window hit counts for Sniffer Dog's runtime rules, shared by every application server.
-- Keys are SHA-256 hashes: no phone, address or id is stored in clear. Short-lived operational data:
-- PgWindowCounter prunes rows older than the longest window. Migrations only add.
CREATE TABLE silokit_security_hits (
    key   text        NOT NULL CHECK (key ~ '^sha256:[0-9a-f]{64}$'),
    at    timestamptz NOT NULL
);
CREATE INDEX silokit_security_hits_key_at ON silokit_security_hits (key, at);
CREATE INDEX silokit_security_hits_at ON silokit_security_hits (at);
