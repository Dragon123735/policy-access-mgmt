package com.example.pac.policy;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Payloads for the policy lifecycle API (snake_case on the wire). */
public final class PolicyDtos {

    private PolicyDtos() {}

    public record ChangeRequestResponse(
            UUID id, ChangeType type, ChangeStatus status, UUID policyId, String name, String description,
            String regoCode, Integer targetVersion, Integer baseVersion, String requestedBy, Instant requestedAt,
            String decidedBy, Instant decidedAt, String decisionComment, Integer appliedVersion) {

        public static ChangeRequestResponse from(ChangeRequest c) {
            return new ChangeRequestResponse(c.getId(), c.getType(), c.getStatus(), c.getPolicyId(), c.getName(),
                    c.getDescription(), c.getRegoCode(), c.getTargetVersion(), c.getBaseVersion(), c.getRequestedBy(),
                    c.getRequestedAt(), c.getDecidedBy(), c.getDecidedAt(), c.getDecisionComment(), c.getAppliedVersion());
        }
    }

    public record DecisionRequest(@Size(max = 2000) String comment) {}

    public record RollbackRequest(@NotNull @Min(1) Integer targetVersion) {}

    public record VersionSummary(int version, String name, String description, String createdBy, Instant createdAt,
                                 UUID changeRequestId) {
        public static VersionSummary from(PolicyVersion v) {
            return new VersionSummary(v.getVersion(), v.getName(), v.getDescription(), v.getCreatedBy(),
                    v.getCreatedAt(), v.getChangeRequestId());
        }
    }

    public record VersionDetail(int version, String name, String description, String regoCode, String createdBy,
                                Instant createdAt, UUID changeRequestId) {
        public static VersionDetail from(PolicyVersion v) {
            return new VersionDetail(v.getVersion(), v.getName(), v.getDescription(), v.getRegoCode(),
                    v.getCreatedBy(), v.getCreatedAt(), v.getChangeRequestId());
        }
    }

    /** Lines are prefixed "+ " (added), "- " (removed) or "  " (unchanged). */
    public record DiffResponse(String from, String to, List<String> lines, int additions, int deletions) {}

    public record SimulateRequest(
            UUID policyId,
            @NotBlank @Size(max = 200_000) String regoCode,
            @Min(1) @Max(500) Integer limit) {}

    public record Flip(UUID decisionId, String action, Map<String, Object> subject, Map<String, Object> resource,
                       boolean before, boolean after, String beforeReason, String afterReason) {}

    /**
     * Result of replaying recent audited decisions against a candidate policy.
     * "before" = the CURRENT active policy set evaluated now; "after" = the same set with the candidate
     * substituted. Only the Rego (POLICY) decisions are replayed, and the original request context is not
     * stored in the audit log, so it is replayed as empty.
     */
    public record SimulationResponse(int evaluated, int unchanged, int newlyAllowed, int newlyDenied,
                                     List<Flip> flips, boolean flipsTruncated, Instant windowFrom, Instant windowTo) {}
}
