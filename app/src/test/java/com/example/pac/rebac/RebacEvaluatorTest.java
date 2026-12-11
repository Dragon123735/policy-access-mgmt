package com.example.pac.rebac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.example.pac.exception.Exceptions.BadRequestException;
import com.example.pac.rebac.RebacEvaluator.ObjectRef;
import com.example.pac.rebac.RebacEvaluator.SubjectRef;
import com.example.pac.rebac.RebacEvaluator.Tuple;
import com.example.pac.rebac.RebacEvaluator.TupleStore;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** A Google-Drive-like schema: docs live in folders, groups have members, ownership implies edit implies view. */
@SuppressWarnings("unchecked")
class RebacEvaluatorTest {

    private static final ObjectMapper M = new ObjectMapper();

    private static final String DOC = """
        {"relations":{"parent":{},"owner":{},
          "editor":{"union":[{"this":{}},{"computed_userset":{"relation":"owner"}}]},
          "viewer":{"union":[{"this":{}},{"computed_userset":{"relation":"editor"}},
                             {"tuple_to_userset":{"tupleset":"parent","computed_userset":"viewer"}}]}}}""";
    private static final String FOLDER = """
        {"relations":{"parent":{},"viewer":{"union":[{"this":{}},{"tuple_to_userset":{"tupleset":"parent","computed_userset":"viewer"}}]}}}""";
    private static final String GROUP = "{\"relations\":{\"member\":{}}}";

    /** In-memory TupleStore. */
    static final class MemStore implements TupleStore {
        final Map<String, NamespaceConfig> namespaces = new HashMap<>();
        final Map<String, List<Tuple>> tuples = new HashMap<>();

        void ns(String type, String json) throws Exception { namespaces.put(type, NamespaceConfig.parse(M.readTree(json))); }

        /** add("doc:readme#viewer@user:alice") or add("doc:x#viewer@group:eng#member") */
        void add(String t) {
            String[] parts = t.split("@", 2);
            String[] left = parts[0].split("#", 2);
            String[] obj = left[0].split(":", 2);
            String[] sub = parts[1].split("#", 2);
            String[] subIdent = sub[0].split(":", 2);
            tuples.computeIfAbsent(obj[0] + ":" + obj[1] + "#" + left[1], k -> new ArrayList<>())
                    .add(new Tuple(subIdent[0], subIdent[1], sub.length > 1 ? sub[1] : ""));
        }

        @Override public List<Tuple> tuples(ObjectRef o, String relation) {
            return tuples.getOrDefault(o + "#" + relation, List.of());
        }
        @Override public Optional<NamespaceConfig> namespace(String type) { return Optional.ofNullable(namespaces.get(type)); }
    }

    private MemStore store;
    private RebacEvaluator ev;

    @BeforeEach
    void setUp() throws Exception {
        store = new MemStore();
        store.ns("doc", DOC);
        store.ns("folder", FOLDER);
        store.ns("group", GROUP);
        ev = new RebacEvaluator(store);
    }

    private boolean can(String object, String relation, String subject) {
        String[] o = object.split(":", 2);
        String[] s = subject.split(":", 2);
        return ev.check(new ObjectRef(o[0], o[1]), relation, new SubjectRef(s[0], s[1], "")).allowed();
    }

    @Test
    void directTupleGrantsTheRelationAndNothingElse() {
        store.add("doc:readme#viewer@user:alice");
        assertThat(can("doc:readme", "viewer", "user:alice")).isTrue();
        assertThat(can("doc:readme", "viewer", "user:bob")).isFalse();
        assertThat(can("doc:readme", "editor", "user:alice")).isFalse();       // viewer does not imply editor
        assertThat(can("doc:other", "viewer", "user:alice")).isFalse();
    }

    @Test
    void ownerImpliesEditorImpliesViewer() {
        store.add("doc:plan#owner@user:alice");
        assertThat(can("doc:plan", "editor", "user:alice")).isTrue();
        assertThat(can("doc:plan", "viewer", "user:alice")).isTrue();
        assertThat(can("doc:plan", "owner", "user:alice")).isTrue();
    }

    @Test
    void permissionsInheritFromTheParentFolder() {
        store.add("doc:readme#parent@folder:root");
        store.add("folder:root#viewer@user:bob");
        var result = ev.check(new ObjectRef("doc", "readme"), "viewer", new SubjectRef("user", "bob", ""));
        assertThat(result.allowed()).isTrue();
        assertThat(String.join(" | ", result.proof())).contains("parent folder:root").contains("direct tuple user:bob");
    }

    @Test
    void inheritanceWalksSeveralLevels() {
        store.add("doc:a#parent@folder:f1");
        store.add("folder:f1#parent@folder:f2");
        store.add("folder:f2#parent@folder:f3");
        store.add("folder:f3#viewer@user:zed");
        assertThat(can("doc:a", "viewer", "user:zed")).isTrue();
        assertThat(can("doc:a", "viewer", "user:eve")).isFalse();
    }

    @Test
    void groupMembershipUsersetsAreFollowedIncludingNestedGroups() {
        store.add("doc:handbook#viewer@group:all#member");
        store.add("group:all#member@group:eng#member");     // group inside group
        store.add("group:eng#member@user:carol");
        assertThat(can("doc:handbook", "viewer", "user:carol")).isTrue();
        assertThat(can("doc:handbook", "viewer", "user:dave")).isFalse();
    }

    @Test
    void cyclesTerminateAndDoNotGrantAccess() {
        store.add("folder:a#parent@folder:b");
        store.add("folder:b#parent@folder:a");
        store.add("group:g1#member@group:g2#member");
        store.add("group:g2#member@group:g1#member");
        assertThat(can("folder:a", "viewer", "user:nobody")).isFalse();
        assertThat(can("group:g1", "member", "user:nobody")).isFalse();
        store.add("group:g2#member@user:real");
        assertThat(can("group:g1", "member", "user:real")).isTrue();      // reachable despite the cycle
    }

    @Test
    void unknownNamespaceOrRelationIsABadRequestNotADeny() {
        assertThatThrownBy(() -> can("widget:1", "viewer", "user:a")).isInstanceOf(BadRequestException.class)
                .hasMessageContaining("unknown namespace");
        assertThatThrownBy(() -> can("doc:1", "deleter", "user:a")).isInstanceOf(BadRequestException.class)
                .hasMessageContaining("no relation 'deleter'");
    }

    @Test
    void aSubjectOfADifferentTypeIsNotConfusedWithAUserOfTheSameId() {
        store.add("doc:x#viewer@user:alice");
        assertThat(ev.check(new ObjectRef("doc", "x"), "viewer", new SubjectRef("service", "alice", "")).allowed()).isFalse();
    }

    @Test
    void wideGraphsAreCutOffByTheNodeBudget() {
        for (int i = 0; i < RebacEvaluator.MAX_NODES + 50; i++) {
            store.add("group:big#member@group:g" + i + "#member");
        }
        assertThatThrownBy(() -> can("group:big", "member", "user:x")).isInstanceOf(BadRequestException.class)
                .hasMessageContaining("too expensive");
    }

    @Test
    void deepChainsAreCutOffByTheDepthLimit() {
        for (int i = 0; i < RebacEvaluator.MAX_DEPTH + 10; i++) {
            store.add("group:d" + i + "#member@group:d" + (i + 1) + "#member");
        }
        assertThatThrownBy(() -> can("group:d0", "member", "user:x")).isInstanceOf(BadRequestException.class)
                .hasMessageContaining("too deep");
    }

    @Test
    void expandListsEveryEffectiveSubjectAndShowsTheTree() {
        store.add("doc:d#owner@user:alice");
        store.add("doc:d#editor@user:bob");
        store.add("doc:d#viewer@group:eng#member");
        store.add("group:eng#member@user:carol");
        store.add("doc:d#parent@folder:root");
        store.add("folder:root#viewer@user:dave");

        Map<String, Object> out = ev.expand(new ObjectRef("doc", "d"), "viewer");

        assertThat((List<String>) out.get("subjects")).containsExactly("user:alice", "user:bob", "user:carol", "user:dave");
        assertThat(out.get("tree").toString()).contains("computed_userset editor").contains("tuple_to_userset parent -> viewer");
    }

    @Test
    void expandSurvivesCycles() {
        store.add("group:g1#member@group:g2#member");
        store.add("group:g2#member@group:g1#member");
        store.add("group:g2#member@user:u");
        assertThat((List<String>) ev.expand(new ObjectRef("group", "g1"), "member").get("subjects")).containsExactly("user:u");
    }

    @Test
    void listObjectsReturnsOnlyObjectsTheSubjectCanReach() {
        store.add("doc:a#viewer@user:alice");
        store.add("doc:b#owner@user:alice");
        store.add("doc:c#viewer@user:bob");
        store.add("doc:d#parent@folder:f");
        store.add("folder:f#viewer@user:alice");

        List<String> found = ev.listObjects(List.of("a", "b", "c", "d"), "doc", "viewer", new SubjectRef("user", "alice", ""), 10);
        assertThat(found).containsExactly("doc:a", "doc:b", "doc:d");
        assertThat(ev.listObjects(List.of("a", "b", "c", "d"), "doc", "viewer", new SubjectRef("user", "alice", ""), 2)).hasSize(2);
    }
}
