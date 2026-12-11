CREATE TABLE policies (
    id          UUID         PRIMARY KEY,
    name        VARCHAR(100) NOT NULL UNIQUE,
    description TEXT,
    rego_code   TEXT         NOT NULL,
    version     INTEGER      NOT NULL DEFAULT 1,
    created_at  TIMESTAMPTZ  NOT NULL,
    updated_at  TIMESTAMPTZ  NOT NULL
);

CREATE TABLE audit_logs (
    id          UUID         PRIMARY KEY,
    decision_id UUID         NOT NULL UNIQUE,
    subject     JSONB        NOT NULL,
    resource    JSONB        NOT NULL,
    action      VARCHAR(100) NOT NULL,
    allowed     BOOLEAN      NOT NULL,
    reason      TEXT,
    "timestamp" TIMESTAMPTZ  NOT NULL
);

CREATE INDEX idx_audit_logs_timestamp ON audit_logs ("timestamp" DESC);
