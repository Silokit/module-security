-- Sniffer Dog freezes (spec 10.2; contracts security/freeze), in the Hub so they survive a Silo
-- restore and platform freezes reach every Silo. Never deleted. Migrations only add.
CREATE TABLE silokit_freezes (
    freeze_id   text        PRIMARY KEY CHECK (freeze_id ~ '^frz_[0-9A-HJKMNP-TV-Z]{26}$'),
    scope       text        NOT NULL CHECK (scope IN ('account', 'wallet', 'order', 'silo', 'platform')),
    target_ref  text        NOT NULL,
    silo_id     text        NULL,
    status      text        NOT NULL CHECK (status IN ('active', 'review_overdue', 'lifted')),
    review_deadline timestamptz NOT NULL,
    record      jsonb       NOT NULL,   -- the full contract freeze record
    created_at  timestamptz NOT NULL DEFAULT now(),
    CHECK ((scope = 'platform') = (silo_id IS NULL)),
    CHECK (record ->> 'freeze_id' = freeze_id AND record ->> 'status' = status)
);
CREATE INDEX silokit_freezes_blocking_idx ON silokit_freezes (silo_id, scope, target_ref) WHERE status <> 'lifted';
CREATE INDEX silokit_freezes_overdue_idx ON silokit_freezes (review_deadline) WHERE status = 'active';

-- Lifecycle in the database too: no deletes; lifted is final; only contract transitions.
CREATE FUNCTION silokit_freezes_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'silokit_freezes rows are never deleted';
    END IF;
    IF OLD.status = 'lifted'
       OR NOT ((OLD.status = 'active' AND NEW.status IN ('review_overdue', 'lifted'))
            OR (OLD.status = 'review_overdue' AND NEW.status = 'lifted'))
       OR NEW.freeze_id <> OLD.freeze_id OR NEW.scope <> OLD.scope OR NEW.target_ref <> OLD.target_ref
       OR NEW.silo_id IS DISTINCT FROM OLD.silo_id THEN
        RAISE EXCEPTION 'freeze % cannot change from % to %', OLD.freeze_id, OLD.status, NEW.status;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER silokit_freezes_lifecycle BEFORE UPDATE OR DELETE ON silokit_freezes
    FOR EACH ROW EXECUTE FUNCTION silokit_freezes_guard();
CREATE TRIGGER silokit_freezes_no_truncate BEFORE TRUNCATE ON silokit_freezes
    FOR EACH STATEMENT EXECUTE FUNCTION silokit_freezes_guard();
