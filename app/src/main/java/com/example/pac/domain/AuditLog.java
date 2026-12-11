package com.example.pac.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PostLoad;
import jakarta.persistence.PostPersist;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import org.springframework.data.domain.Persistable;

/**
 * Immutable record of one authorization decision, hash-chained to its predecessor (see AuditChain).
 * Implements Persistable because the id is assigned up-front; otherwise Spring Data would treat it as
 * existing and run a SELECT + merge before every insert on this hot path.
 */
@Entity
@Table(name = "audit_logs")
public class AuditLog implements Persistable<UUID> {

    @Id
    private UUID id;

    @Column(name = "decision_id", nullable = false, updatable = false)
    private UUID decisionId;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, updatable = false, columnDefinition = "jsonb")
    private Map<String, Object> subject;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, updatable = false, columnDefinition = "jsonb")
    private Map<String, Object> resource;

    @Column(nullable = false, updatable = false, length = 100)
    private String action;

    @Column(nullable = false, updatable = false)
    private boolean allowed;

    @Column(updatable = false, columnDefinition = "text")
    private String reason;

    @Column(name = "timestamp", nullable = false, updatable = false)
    private Instant timestamp;

    @Column(updatable = false)
    private Long seq;

    @Column(name = "prev_hash", updatable = false, length = 64)
    private String prevHash;

    @Column(updatable = false, length = 64)
    private String hash;

    @Column(nullable = false, updatable = false, length = 10)
    private String kind;

    @Transient
    private boolean isNew = true;

    protected AuditLog() {}

    public AuditLog(UUID decisionId, String kind, Map<String, Object> subject, Map<String, Object> resource,
                    String action, boolean allowed, String reason, Instant timestamp,
                    long seq, String prevHash, String hash) {
        this.id = UUID.randomUUID();
        this.decisionId = decisionId;
        this.kind = kind;
        this.subject = subject;
        this.resource = resource;
        this.action = action;
        this.allowed = allowed;
        this.reason = reason;
        this.timestamp = timestamp;
        this.seq = seq;
        this.prevHash = prevHash;
        this.hash = hash;
    }

    @PostPersist
    @PostLoad
    void markNotNew() {
        this.isNew = false;
    }

    @Override public boolean isNew() { return isNew; }
    @Override public UUID getId() { return id; }
    public UUID getDecisionId() { return decisionId; }
    public Map<String, Object> getSubject() { return subject; }
    public Map<String, Object> getResource() { return resource; }
    public String getAction() { return action; }
    public boolean isAllowed() { return allowed; }
    public String getReason() { return reason; }
    public Instant getTimestamp() { return timestamp; }
    public Long getSeq() { return seq; }
    public String getPrevHash() { return prevHash; }
    public String getHash() { return hash; }
    public String getKind() { return kind; }
}
