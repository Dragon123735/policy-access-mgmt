package com.example.pac.rebac;

import com.example.pac.exception.Exceptions.BadRequestException;
import com.example.pac.rebac.NamespaceConfig.Computed;
import com.example.pac.rebac.NamespaceConfig.Rewrite;
import com.example.pac.rebac.NamespaceConfig.This;
import com.example.pac.rebac.NamespaceConfig.TupleToUserset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Zanzibar-style relationship evaluation: check, expand, list-objects.
 *
 * <p>Pure logic over a {@link TupleStore}, so it is unit-testable without a database. Two guards keep a
 * hostile or accidentally cyclic graph from hurting the service:
 * <ul>
 *   <li>a visited set per query: an (object, relation) pair is explored at most once, so cycles terminate
 *       (correct because rewrites are union-only, i.e. monotone);</li>
 *   <li>a node budget: pathological fan-out aborts with a 400 instead of exhausting the database.</li>
 * </ul>
 */
public class RebacEvaluator {

    public static final int MAX_NODES = 5_000;
    public static final int MAX_DEPTH = 64;

    public record ObjectRef(String type, String id) {
        @Override public String toString() { return type + ":" + id; }
    }

    public record SubjectRef(String type, String id, String relation) {
        public boolean isUserset() { return !relation.isEmpty(); }
        @Override public String toString() { return type + ":" + id + (isUserset() ? "#" + relation : ""); }
    }

    /** A stored tuple's subject side (the object/relation are known from the lookup). */
    public record Tuple(String subjectType, String subjectId, String subjectRelation) {
        SubjectRef subject() { return new SubjectRef(subjectType, subjectId, subjectRelation); }
    }

    public interface TupleStore {
        List<Tuple> tuples(ObjectRef object, String relation);

        Optional<NamespaceConfig> namespace(String objectType);
    }

    public record CheckResult(boolean allowed, List<String> proof) {}

    private final TupleStore store;

    public RebacEvaluator(TupleStore store) {
        this.store = store;
    }

    // ---- check ------------------------------------------------------------------------------------

    public CheckResult check(ObjectRef object, String relation, SubjectRef subject) {
        requireKnownRelation(object, relation);
        Ctx ctx = new Ctx();
        Optional<List<String>> proof = check(object, relation, subject, ctx);
        return new CheckResult(proof.isPresent(), proof.orElse(List.of()));
    }

    private Optional<List<String>> check(ObjectRef object, String relation, SubjectRef subject, Ctx ctx) {
        String node = object + "#" + relation;
        if (!ctx.visited.add(node)) {
            return Optional.empty();                 // already explored (or a cycle): nothing new here
        }
        ctx.spend();
        ctx.enter();
        try {
            return checkRewrites(object, relation, subject, ctx, node);
        } finally {
            ctx.leave();
        }
    }

    private Optional<List<String>> checkRewrites(ObjectRef object, String relation, SubjectRef subject, Ctx ctx, String node) {
        for (Rewrite rewrite : rewritesOf(object, relation)) {
            if (rewrite instanceof This) {
                for (Tuple t : store.tuples(object, relation)) {
                    if (!t.subjectRelation().isEmpty()) {
                        // userset: "everyone who is <t.subject>#<rel>"
                        Optional<List<String>> via = check(new ObjectRef(t.subjectType(), t.subjectId()),
                                t.subjectRelation(), subject, ctx);
                        if (via.isPresent()) {
                            return Optional.of(prepend(node + " <- member of userset " + t.subject(), via.get()));
                        }
                    } else if (t.subject().equals(subject)) {
                        return Optional.of(List.of(node + " <- direct tuple " + subject));
                    }
                }
            } else if (rewrite instanceof Computed c) {
                Optional<List<String>> via = check(object, c.relation(), subject, ctx);
                if (via.isPresent()) {
                    return Optional.of(prepend(node + " <- also holders of " + c.relation(), via.get()));
                }
            } else if (rewrite instanceof TupleToUserset t) {
                for (Tuple link : store.tuples(object, t.tupleset())) {
                    if (!link.subjectRelation().isEmpty()) {
                        continue;                    // a tupleset must point at concrete objects
                    }
                    ObjectRef parent = new ObjectRef(link.subjectType(), link.subjectId());
                    Optional<List<String>> via = check(parent, t.computed(), subject, ctx);
                    if (via.isPresent()) {
                        return Optional.of(prepend(node + " <- " + t.tupleset() + " " + parent + " -> " + t.computed(), via.get()));
                    }
                }
            }
        }
        return Optional.empty();
    }

    // ---- expand -----------------------------------------------------------------------------------

    /**
     * The full set of subjects that hold {@code relation} on {@code object}, as a tree that shows WHY
     * ({@code tree}) and as a flat, sorted list of concrete subjects ({@code subjects}).
     */
    public Map<String, Object> expand(ObjectRef object, String relation) {
        requireKnownRelation(object, relation);
        Ctx ctx = new Ctx();
        Set<String> concrete = new TreeSet<>();
        Map<String, Object> tree = expandNode(object, relation, ctx, concrete);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("object", object.toString());
        out.put("relation", relation);
        out.put("subjects", new ArrayList<>(concrete));
        out.put("tree", tree);
        return out;
    }

    private Map<String, Object> expandNode(ObjectRef object, String relation, Ctx ctx, Set<String> concrete) {
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("node", object + "#" + relation);
        if (!ctx.visited.add(object + "#" + relation)) {
            node.put("note", "already expanded (shared node or cycle)");
            return node;
        }
        ctx.spend();
        ctx.enter();
        try {
            expandChildren(object, relation, ctx, concrete, node);
        } finally {
            ctx.leave();
        }
        return node;
    }

    private void expandChildren(ObjectRef object, String relation, Ctx ctx, Set<String> concrete, Map<String, Object> node) {
        List<Object> children = new ArrayList<>();
        for (Rewrite rewrite : rewritesOf(object, relation)) {
            Map<String, Object> child = new LinkedHashMap<>();
            if (rewrite instanceof This) {
                child.put("via", "this");
                List<String> direct = new ArrayList<>();
                List<Object> usersets = new ArrayList<>();
                for (Tuple t : store.tuples(object, relation)) {
                    if (t.subjectRelation().isEmpty()) {
                        direct.add(t.subject().toString());
                        concrete.add(t.subject().toString());
                    } else {
                        usersets.add(expandNode(new ObjectRef(t.subjectType(), t.subjectId()), t.subjectRelation(), ctx, concrete));
                    }
                }
                child.put("subjects", direct);
                if (!usersets.isEmpty()) child.put("usersets", usersets);
            } else if (rewrite instanceof Computed c) {
                child.put("via", "computed_userset " + c.relation());
                child.put("expanded", expandNode(object, c.relation(), ctx, concrete));
            } else if (rewrite instanceof TupleToUserset t) {
                child.put("via", "tuple_to_userset " + t.tupleset() + " -> " + t.computed());
                List<Object> parents = new ArrayList<>();
                for (Tuple link : store.tuples(object, t.tupleset())) {
                    if (link.subjectRelation().isEmpty()) {
                        parents.add(expandNode(new ObjectRef(link.subjectType(), link.subjectId()), t.computed(), ctx, concrete));
                    }
                }
                child.put("parents", parents);
            }
            children.add(child);
        }
        node.put("children", children);
    }

    // ---- list objects -----------------------------------------------------------------------------

    /** Objects of {@code objectType} on which {@code subject} holds {@code relation}, from a candidate set. */
    public List<String> listObjects(Iterable<String> candidateIds, String objectType, String relation,
                                    SubjectRef subject, int limit) {
        ObjectRef probe = new ObjectRef(objectType, "_");
        requireKnownRelation(probe, relation);
        List<String> out = new ArrayList<>();
        for (String id : candidateIds) {
            if (out.size() >= limit) {
                break;
            }
            if (check(new ObjectRef(objectType, id), relation, subject, new Ctx()).isPresent()) {
                out.add(objectType + ":" + id);
            }
        }
        return out;
    }

    // ---- helpers ----------------------------------------------------------------------------------

    private List<Rewrite> rewritesOf(ObjectRef object, String relation) {
        Optional<NamespaceConfig> ns = store.namespace(object.type());
        if (ns.isEmpty()) {
            return List.of(new This());              // unconfigured type: direct tuples only
        }
        return ns.get().rewrites(relation).orElse(List.of());
    }

    private void requireKnownRelation(ObjectRef object, String relation) {
        Optional<NamespaceConfig> ns = store.namespace(object.type());
        if (ns.isEmpty()) {
            throw new BadRequestException("unknown namespace '" + object.type() + "' (define it with PUT /api/v1/rebac/namespaces/" + object.type() + ")");
        }
        if (ns.get().rewrites(relation).isEmpty()) {
            throw new BadRequestException("namespace '" + object.type() + "' has no relation '" + relation + "'");
        }
    }

    private static List<String> prepend(String head, List<String> rest) {
        List<String> out = new ArrayList<>(rest.size() + 1);
        out.add(head);
        out.addAll(rest);
        return out;
    }

    private static final class Ctx {
        final Set<String> visited = new HashSet<>();
        int nodes;
        int depth;

        void enter() {
            if (++depth > MAX_DEPTH) {
                throw new BadRequestException("relationship chain too deep (more than " + MAX_DEPTH + " levels)");
            }
        }

        void leave() { depth--; }

        void spend() {
            if (++nodes > MAX_NODES) {
                throw new BadRequestException("relationship query too expensive (more than " + MAX_NODES + " nodes); simplify the graph or the schema");
            }
        }
    }
}
