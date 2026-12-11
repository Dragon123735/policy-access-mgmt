package com.example.pac.rebac;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Request/response payloads for the relationship API (snake_case on the wire). */
public final class RebacDtos {

    private RebacDtos() {}

    private static final String REL = "[a-z][a-z0-9_]{0,63}";

    /** {@code object} is "type:id"; {@code subject} is "type:id" or a userset "type:id#relation". */
    public record TupleRequest(
            @NotBlank @Size(max = 330) String object,
            @NotBlank @Pattern(regexp = REL) String relation,
            @NotBlank @Size(max = 400) String subject) {}

    public record TupleResponse(String object, String relation, String subject, String createdBy, Instant createdAt) {
        static TupleResponse from(RelationTuple t) {
            String subject = t.getSubjectType() + ":" + t.getSubjectId()
                    + (t.getSubjectRelation().isEmpty() ? "" : "#" + t.getSubjectRelation());
            return new TupleResponse(t.getObjectType() + ":" + t.getObjectId(), t.getRelation(), subject,
                    t.getCreatedBy(), t.getCreatedAt());
        }
    }

    public record CheckRequest(
            @NotBlank @Size(max = 330) String object,
            @NotBlank @Pattern(regexp = REL) String relation,
            @NotBlank @Size(max = 330) String subject) {}

    public record CheckResponse(boolean allowed, List<String> proof, UUID decisionId) {}

    public record ExpandRequest(
            @NotBlank @Size(max = 330) String object,
            @NotBlank @Pattern(regexp = REL) String relation) {}

    public record ListObjectsRequest(
            @NotBlank @Pattern(regexp = REL) String objectType,
            @NotBlank @Pattern(regexp = REL) String relation,
            @NotBlank @Size(max = 330) String subject,
            @Min(1) @Max(1000) Integer limit) {}

    public record ListObjectsResponse(List<String> objects, boolean truncated) {}

    public record NamespaceRequest(@NotNull JsonNode config) {}

    public record NamespaceResponse(String name, Map<String, Object> config, String updatedBy, Instant updatedAt) {
        static NamespaceResponse from(RebacNamespace n) {
            return new NamespaceResponse(n.getName(), n.getConfig(), n.getUpdatedBy(), n.getUpdatedAt());
        }
    }
}
