-- Break-glass sessions (spec 10.3; contracts security/break-glass). Append-only: a session is never
-- edited, shortened into the past, extended or deleted; it simply expires. Every column the
-- contract requires is NOT NULL, and the database repeats the checks that matter.
-- Migrations only add.
CREATE TABLE silokit_break_glass_sessions (
    audit_id                 text        PRIMARY KEY CHECK (audit_id ~ '^aud_[0-9A-HJKMNP-TV-Z]{26}$'),
    actor                    text        NOT NULL CHECK (actor <> ''),
    recovery_credential_ref  text        NOT NULL CHECK (recovery_credential_ref ~ '^vault://[A-Za-z0-9/_.-]+$'),
    authentication_assurance text        NOT NULL CHECK (authentication_assurance = 'phishing_resistant'),
    authorization_ref        text        NOT NULL CHECK (btrim(authorization_ref) <> ''),
    reason                   text        NOT NULL CHECK (btrim(reason) <> '' AND char_length(reason) <= 2000),
    started_at               timestamptz NOT NULL,
    expires_at               timestamptz NOT NULL,
    alert_ref                text        NOT NULL CHECK (alert_ref <> ''),
    recorded_at              timestamptz NOT NULL DEFAULT now(),
    CHECK (expires_at > started_at)
);
CREATE INDEX silokit_break_glass_actor_expires ON silokit_break_glass_sessions (actor, expires_at);

CREATE FUNCTION silokit_break_glass_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'break-glass sessions are append-only' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER silokit_break_glass_no_change BEFORE UPDATE OR DELETE ON silokit_break_glass_sessions
    FOR EACH ROW EXECUTE FUNCTION silokit_break_glass_append_only();
CREATE TRIGGER silokit_break_glass_no_truncate BEFORE TRUNCATE ON silokit_break_glass_sessions
    FOR EACH STATEMENT EXECUTE FUNCTION silokit_break_glass_append_only();
