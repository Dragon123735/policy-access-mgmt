-- ReBAC (Zanzibar-style): namespaces define relations + userset rewrites; tuples are the facts.
CREATE TABLE rebac_namespaces (
    name        VARCHAR(64) PRIMARY KEY,
    config      JSONB        NOT NULL,
    updated_by  VARCHAR(100) NOT NULL,
    updated_at  TIMESTAMPTZ  NOT NULL
);

CREATE TABLE relation_tuples (
    id               UUID         PRIMARY KEY,
    object_type      VARCHAR(64)  NOT NULL,
    object_id        VARCHAR(255) NOT NULL,
    relation         VARCHAR(64)  NOT NULL,
    subject_type     VARCHAR(64)  NOT NULL,
    subject_id       VARCHAR(255) NOT NULL,
    -- '' for a concrete subject (user:alice), a relation name for a userset (group:eng#member)
    subject_relation VARCHAR(64)  NOT NULL DEFAULT '',
    created_by       VARCHAR(100) NOT NULL,
    created_at       TIMESTAMPTZ  NOT NULL,
    CONSTRAINT uq_tuple UNIQUE (object_type, object_id, relation, subject_type, subject_id, subject_relation)
);
CREATE INDEX idx_tuples_object  ON relation_tuples (object_type, object_id, relation);
CREATE INDEX idx_tuples_subject ON relation_tuples (subject_type, subject_id, subject_relation);

-- Every version of every policy, append-only. policies.version points at the active one.
-- No foreign key on purpose: history must survive deletion of the policy.
CREATE TABLE policy_versions (
    id                UUID         PRIMARY KEY,
    policy_id         UUID         NOT NULL,
    version           INTEGER      NOT NULL,
    name              VARCHAR(100) NOT NULL,
    description       TEXT,
    rego_code         TEXT         NOT NULL,
    created_by        VARCHAR(100) NOT NULL,
    created_at        TIMESTAMPTZ  NOT NULL,
    change_request_id UUID,
    CONSTRAINT uq_policy_version UNIQUE (policy_id, version)
);

-- Two-person rule: nothing changes a policy except an approved change request.
CREATE TABLE change_requests (
    id               UUID         PRIMARY KEY,
    type             VARCHAR(16)  NOT NULL,   -- CREATE | UPDATE | DELETE | ROLLBACK
    status           VARCHAR(16)  NOT NULL,   -- PENDING | APPROVED | REJECTED | CANCELLED
    policy_id        UUID,                    -- null for CREATE until applied
    name             VARCHAR(100),
    description      TEXT,
    rego_code        TEXT,
    target_version   INTEGER,                 -- ROLLBACK: version whose content is restored
    base_version     INTEGER,                 -- version the request was made against (stale-request check)
    requested_by     VARCHAR(100) NOT NULL,
    requested_at     TIMESTAMPTZ  NOT NULL,
    decided_by       VARCHAR(100),
    decided_at       TIMESTAMPTZ,
    decision_comment TEXT,
    applied_version  INTEGER
);
CREATE INDEX idx_change_requests_status ON change_requests (status, requested_at DESC);
