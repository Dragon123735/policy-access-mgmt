package com.example.pac.policy;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/** A proposed policy change awaiting a second administrator (the two-person rule). */
@Entity
@Table(name = "change_requests")
public class ChangeRequest {

    @Id
    private UUID id;
    @Enumerated(EnumType.STRING) @Column(nullable = false, updatable = false) private ChangeType type;
    @Enumerated(EnumType.STRING) @Column(nullable = false) private ChangeStatus status;
    @Column(name = "policy_id") private UUID policyId;
    @Column(updatable = false, length = 100) private String name;
    @Column(updatable = false, columnDefinition = "text") private String description;
    @Column(name = "rego_code", updatable = false, columnDefinition = "text") private String regoCode;
    @Column(name = "target_version", updatable = false) private Integer targetVersion;
    @Column(name = "base_version", updatable = false) private Integer baseVersion;
    @Column(name = "requested_by", nullable = false, updatable = false) private String requestedBy;
    @Column(name = "requested_at", nullable = false, updatable = false) private Instant requestedAt;
    @Column(name = "decided_by") private String decidedBy;
    @Column(name = "decided_at") private Instant decidedAt;
    @Column(name = "decision_comment", columnDefinition = "text") private String decisionComment;
    @Column(name = "applied_version") private Integer appliedVersion;

    protected ChangeRequest() {}

    public ChangeRequest(ChangeType type, UUID policyId, String name, String description, String regoCode,
                         Integer targetVersion, Integer baseVersion, String requestedBy) {
        this.id = UUID.randomUUID();
        this.type = type;
        this.status = ChangeStatus.PENDING;
        this.policyId = policyId;
        this.name = name;
        this.description = description;
        this.regoCode = regoCode;
        this.targetVersion = targetVersion;
        this.baseVersion = baseVersion;
        this.requestedBy = requestedBy;
        this.requestedAt = Instant.now();
    }

    public void decide(ChangeStatus newStatus, String by, String comment) {
        this.status = newStatus;
        this.decidedBy = by;
        this.decisionComment = comment;
        this.decidedAt = Instant.now();
    }

    public void applied(UUID policyId, int version) {
        this.policyId = policyId;
        this.appliedVersion = version;
    }

    public UUID getId() { return id; }
    public ChangeType getType() { return type; }
    public ChangeStatus getStatus() { return status; }
    public UUID getPolicyId() { return policyId; }
    public String getName() { return name; }
    public String getDescription() { return description; }
    public String getRegoCode() { return regoCode; }
    public Integer getTargetVersion() { return targetVersion; }
    public Integer getBaseVersion() { return baseVersion; }
    public String getRequestedBy() { return requestedBy; }
    public Instant getRequestedAt() { return requestedAt; }
    public String getDecidedBy() { return decidedBy; }
    public Instant getDecidedAt() { return decidedAt; }
    public String getDecisionComment() { return decisionComment; }
    public Integer getAppliedVersion() { return appliedVersion; }
}
