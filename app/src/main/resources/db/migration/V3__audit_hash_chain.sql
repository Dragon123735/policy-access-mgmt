-- Tamper-evident audit log.
--   seq        position in the chain (1-based, gap-free)
--   prev_hash  hash of the previous entry ("000...0" for the first)
--   hash       HMAC-SHA256(secret key held by the application, prev_hash || canonical entry)
--   kind       which engine produced the decision (POLICY = OPA/Rego, REBAC = relationship graph)
-- Rows written before this migration have NULL seq/hash ("legacy") and are not covered by the chain.
ALTER TABLE audit_logs ADD COLUMN seq       BIGINT;
ALTER TABLE audit_logs ADD COLUMN prev_hash VARCHAR(64);
ALTER TABLE audit_logs ADD COLUMN hash      VARCHAR(64);
ALTER TABLE audit_logs ADD COLUMN kind      VARCHAR(10) NOT NULL DEFAULT 'POLICY';

CREATE UNIQUE INDEX uq_audit_logs_seq ON audit_logs (seq);

-- Defence in depth: the application role can only append. This stops bugs and casual tampering;
-- it does NOT stop the table owner (who can disable the trigger) - that is what the keyed hash chain is for.
CREATE FUNCTION audit_logs_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only (% blocked)', TG_OP USING ERRCODE = 'restrict_violation';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_logs_immutable
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_immutable();
