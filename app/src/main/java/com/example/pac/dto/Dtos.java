package com.example.pac.dto;

import com.example.pac.domain.AuditLog;
import com.example.pac.domain.Policy;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Request/response payloads. JSON is snake_case globally (spring.jackson.property-naming-strategy),
 * so e.g. {@code regoCode} is {@code rego_code} on the wire.
 */
public final class Dtos {

    private Dtos() {}

    public record LoginRequest(
            @NotBlank @Size(max = 100) String username,
            @NotBlank @Size(max = 200) String password) {}

    public record LoginResponse(String token, String tokenType, long expiresIn, List<String> roles) {}

    public record AuthorizeRequest(
            @NotNull Map<String, Object> subject,
            @NotNull Map<String, Object> resource,
            @NotBlank @Size(max = 100) String action,
            Map<String, Object> context) {}

    public record AuthorizeResponse(boolean allowed, String reason, UUID decisionId) {}

    public record PolicyRequest(
            @NotBlank @Size(max = 100) String name,
            @Size(max = 2000) String description,
            @NotBlank @Size(max = 200_000) String regoCode) {}

    public record PolicyResponse(
            UUID id, String name, String description, String regoCode,
            int version, Instant createdAt, Instant updatedAt) {

        public static PolicyResponse from(Policy p) {
            return new PolicyResponse(p.getId(), p.getName(), p.getDescription(), p.getRegoCode(),
                    p.getVersion(), p.getCreatedAt(), p.getUpdatedAt());
        }
    }

    public record AuditLogResponse(
            UUID decisionId, Map<String, Object> subject, Map<String, Object> resource,
            String action, boolean allowed, String reason, Instant timestamp) {

        public static AuditLogResponse from(AuditLog a) {
            return new AuditLogResponse(a.getDecisionId(), a.getSubject(), a.getResource(),
                    a.getAction(), a.isAllowed(), a.getReason(), a.getTimestamp());
        }
    }

    public record PageResponse<T>(List<T> items, long total, int limit, int offset) {}

    public record ApiError(Instant timestamp, int status, String error, String message, List<String> details) {}
}
