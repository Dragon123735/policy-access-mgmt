package com.example.pac.rebac;

import com.example.pac.exception.Exceptions.BadRequestException;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Schema for one object type, in the style of Google Zanzibar's namespace configuration.
 *
 * <pre>
 * {
 *   "relations": {
 *     "parent": {},
 *     "owner":  {},
 *     "editor": { "union": [ {"this": {}}, {"computed_userset": {"relation": "owner"}} ] },
 *     "viewer": { "union": [ {"this": {}}, {"computed_userset": {"relation": "editor"}},
 *                            {"tuple_to_userset": {"tupleset": "parent", "computed_userset": "viewer"}} ] }
 *   }
 * }
 * </pre>
 * A relation with no {@code union} is just {@code this} (directly assigned tuples). Supported rewrites:
 * <ul>
 *   <li>{@code this} - subjects written directly on object#relation (including usersets such as group:eng#member)</li>
 *   <li>{@code computed_userset} - "also anyone who has {@code relation} on the same object"</li>
 *   <li>{@code tuple_to_userset} - "follow {@code tupleset} to another object and check {@code computed_userset} there"</li>
 * </ul>
 * Only union is supported (no intersection/exclusion): evaluation is monotone, which keeps cycle handling
 * simple and correct. See ADR-006.
 */
public final class NamespaceConfig {

    static final Pattern NAME = Pattern.compile("[a-z][a-z0-9_]{0,63}");

    public sealed interface Rewrite permits This, Computed, TupleToUserset {}

    public record This() implements Rewrite {}

    public record Computed(String relation) implements Rewrite {}

    public record TupleToUserset(String tupleset, String computed) implements Rewrite {}

    private final Map<String, List<Rewrite>> relations;

    private NamespaceConfig(Map<String, List<Rewrite>> relations) {
        this.relations = relations;
    }

    public Optional<List<Rewrite>> rewrites(String relation) {
        return Optional.ofNullable(relations.get(relation));
    }

    public boolean allowsDirectTuples(String relation) {
        return rewrites(relation).map(r -> r.stream().anyMatch(x -> x instanceof This)).orElse(false);
    }

    public Iterable<String> relationNames() {
        return relations.keySet();
    }

    /** Parses and validates a namespace document. Throws BadRequestException with a precise message. */
    public static NamespaceConfig parse(JsonNode json) {
        JsonNode rels = json == null ? null : json.get("relations");
        if (rels == null || !rels.isObject() || rels.isEmpty()) {
            throw new BadRequestException("namespace config needs a non-empty \"relations\" object");
        }
        Map<String, List<Rewrite>> parsed = new LinkedHashMap<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = rels.fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> e = it.next();
            requireName(e.getKey(), "relation name");
            parsed.put(e.getKey(), parseRelation(e.getKey(), e.getValue()));
        }
        // Reference checks: computed_userset and tupleset must name relations of THIS namespace.
        parsed.forEach((name, rewrites) -> rewrites.forEach(r -> {
            if (r instanceof Computed c && !parsed.containsKey(c.relation())) {
                throw new BadRequestException("relation '" + name + "': computed_userset refers to unknown relation '" + c.relation() + "'");
            }
            if (r instanceof TupleToUserset t && !parsed.containsKey(t.tupleset())) {
                throw new BadRequestException("relation '" + name + "': tupleset refers to unknown relation '" + t.tupleset() + "'");
            }
        }));
        return new NamespaceConfig(parsed);
    }

    private static List<Rewrite> parseRelation(String name, JsonNode def) {
        if (def == null || !def.isObject()) {
            throw new BadRequestException("relation '" + name + "' must be an object");
        }
        JsonNode union = def.get("union");
        if (union == null) {
            return List.of(new This());
        }
        if (!union.isArray() || union.isEmpty()) {
            throw new BadRequestException("relation '" + name + "': union must be a non-empty array");
        }
        List<Rewrite> out = new ArrayList<>();
        for (JsonNode child : union) {
            if (child.size() != 1) {
                throw new BadRequestException("relation '" + name + "': each union member must have exactly one key");
            }
            if (child.has("this")) {
                out.add(new This());
            } else if (child.has("computed_userset")) {
                out.add(new Computed(requireName(child.path("computed_userset").path("relation").asText(""), "computed_userset.relation")));
            } else if (child.has("tuple_to_userset")) {
                JsonNode t = child.get("tuple_to_userset");
                out.add(new TupleToUserset(requireName(t.path("tupleset").asText(""), "tuple_to_userset.tupleset"),
                        requireName(t.path("computed_userset").asText(""), "tuple_to_userset.computed_userset")));
            } else {
                throw new BadRequestException("relation '" + name + "': unknown rewrite " + child.fieldNames().next()
                        + " (expected this, computed_userset or tuple_to_userset)");
            }
        }
        return List.copyOf(out);
    }

    private static String requireName(String value, String what) {
        if (!NAME.matcher(value).matches()) {
            throw new BadRequestException(what + " '" + value + "' must match " + NAME.pattern());
        }
        return value;
    }
}
