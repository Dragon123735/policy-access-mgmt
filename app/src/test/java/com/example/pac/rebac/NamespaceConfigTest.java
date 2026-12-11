package com.example.pac.rebac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.example.pac.exception.Exceptions.BadRequestException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

class NamespaceConfigTest {

    private static final ObjectMapper M = new ObjectMapper();

    private static NamespaceConfig parse(String json) throws Exception {
        return NamespaceConfig.parse(M.readTree(json));
    }

    @Test
    void relationWithoutUnionIsDirectOnly() throws Exception {
        NamespaceConfig c = parse("{\"relations\":{\"owner\":{}}}");
        assertThat(c.allowsDirectTuples("owner")).isTrue();
        assertThat(c.rewrites("owner").orElseThrow()).hasSize(1);
    }

    @Test
    void parsesAllThreeRewriteKinds() throws Exception {
        NamespaceConfig c = parse("""
            {"relations":{"parent":{},"owner":{},
              "viewer":{"union":[{"this":{}},{"computed_userset":{"relation":"owner"}},
                                 {"tuple_to_userset":{"tupleset":"parent","computed_userset":"viewer"}}]}}}""");
        assertThat(c.rewrites("viewer").orElseThrow()).hasSize(3);
    }

    @Test
    void computedOnlyRelationCannotBeAssignedDirectly() throws Exception {
        NamespaceConfig c = parse("{\"relations\":{\"owner\":{},\"admin\":{\"union\":[{\"computed_userset\":{\"relation\":\"owner\"}}]}}}");
        assertThat(c.allowsDirectTuples("admin")).isFalse();
    }

    @Test
    void rejectsBadSchemasWithPreciseMessages() {
        assertThatThrownBy(() -> parse("{}")).isInstanceOf(BadRequestException.class).hasMessageContaining("relations");
        assertThatThrownBy(() -> parse("{\"relations\":{\"Bad-Name\":{}}}")).hasMessageContaining("must match");
        assertThatThrownBy(() -> parse("{\"relations\":{\"a\":{\"union\":[{\"computed_userset\":{\"relation\":\"nope\"}}]}}}"))
                .hasMessageContaining("unknown relation 'nope'");
        assertThatThrownBy(() -> parse("{\"relations\":{\"a\":{\"union\":[{\"tuple_to_userset\":{\"tupleset\":\"missing\",\"computed_userset\":\"a\"}}]}}}"))
                .hasMessageContaining("tupleset refers to unknown relation 'missing'");
        assertThatThrownBy(() -> parse("{\"relations\":{\"a\":{\"union\":[{\"intersection\":{}}]}}}"))
                .hasMessageContaining("unknown rewrite intersection");
        assertThatThrownBy(() -> parse("{\"relations\":{\"a\":{\"union\":[]}}}")).hasMessageContaining("non-empty");
    }
}
