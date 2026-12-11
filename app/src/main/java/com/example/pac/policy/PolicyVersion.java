package com.example.pac.policy;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/** Immutable snapshot of a policy at one version. History is append-only and survives policy deletion. */
@Entity
@Table(name = "policy_versions")
public class PolicyVersion {

    @Id
    private UUID id;
    @Column(name = "policy_id", nullable = false, updatable = false) private UUID policyId;
    @Column(nullable = false, updatable = false) private int version;
    @Column(nullable = false, updatable = false, length = 100) private String name;
    @Column(updatable = false, columnDefinition = "text") private String description;
    @Column(name = "rego_code", nullable = false, updatable = false, columnDefinition = "text") private String regoCode;
    @Column(name = "created_by", nullable = false, updatable = false) private String createdBy;
    @Column(name = "created_at", nullable = false, updatable = false) private Instant createdAt;
    @Column(name = "change_request_id", updatable = false) private UUID changeRequestId;

    protected PolicyVersion() {}

    public PolicyVersion(UUID policyId, int version, String name, String description, String regoCode,
                         String createdBy, UUID changeRequestId) {
        this.id = UUID.randomUUID();
        this.policyId = policyId;
        this.version = version;
        this.name = name;
        this.description = description;
        this.regoCode = regoCode;
        this.createdBy = createdBy;
        this.createdAt = Instant.now();
        this.changeRequestId = changeRequestId;
    }

    public UUID getId() { return id; }
    public UUID getPolicyId() { return policyId; }
    public int getVersion() { return version; }
    public String getName() { return name; }
    public String getDescription() { return description; }
    public String getRegoCode() { return regoCode; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
    public UUID getChangeRequestId() { return changeRequestId; }
}
