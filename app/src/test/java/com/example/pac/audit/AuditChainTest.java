package com.example.pac.audit;

import static org.assertj.core.api.Assertions.assertThat;

import com.example.pac.config.AuditProperties;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class AuditChainTest {

    private static final String KEY = "unit-test-audit-key-unit-test-audit-key-01";
    private final AuditChain chain = new AuditChain(new AuditProperties(KEY));
    private final UUID id = UUID.fromString("00000000-0000-0000-0000-000000000001");
    private final Instant ts = Instant.parse("2026-12-11T10:15:30.123456Z");

    private String canon(Map<String, Object> subject) {
        return chain.canonical(1, id, ts, "POLICY", subject, Map.of("type", "doc"), "read", true, "ok");
    }

    @Test
    void canonicalFormIgnoresKeyOrder() {
        Map<String, Object> a = new java.util.LinkedHashMap<>();
        a.put("id", "alice"); a.put("roles", List.of("USER"));
        Map<String, Object> b = new java.util.LinkedHashMap<>();
        b.put("roles", List.of("USER")); b.put("id", "alice");
        assertThat(canon(a)).isEqualTo(canon(b));
    }

    @Test
    void canonicalFormNormalisesNumbersSoJsonbRoundTripsDoNotBreakVerification() {
        // PostgreSQL jsonb may hand back 1 for 1.0 or 100 for 1e2; the hash must not care.
        assertThat(canon(Map.of("n", 1))).isEqualTo(canon(Map.of("n", 1.0)));
        assertThat(canon(Map.of("n", 100))).isEqualTo(canon(Map.of("n", 1e2)));
        assertThat(canon(Map.of("n", 0))).isEqualTo(canon(Map.of("n", 0.0)));
        assertThat(canon(Map.of("n", 1))).isNotEqualTo(canon(Map.of("n", 2)));
    }

    @Test
    void anyChangedFieldChangesTheCanonicalForm() {
        String base = chain.canonical(1, id, ts, "POLICY", Map.of(), Map.of(), "read", true, "ok");
        assertThat(chain.canonical(2, id, ts, "POLICY", Map.of(), Map.of(), "read", true, "ok")).isNotEqualTo(base);
        assertThat(chain.canonical(1, id, ts.plusNanos(1000), "POLICY", Map.of(), Map.of(), "read", true, "ok")).isNotEqualTo(base);
        assertThat(chain.canonical(1, id, ts, "REBAC", Map.of(), Map.of(), "read", true, "ok")).isNotEqualTo(base);
        assertThat(chain.canonical(1, id, ts, "POLICY", Map.of(), Map.of(), "write", true, "ok")).isNotEqualTo(base);
        assertThat(chain.canonical(1, id, ts, "POLICY", Map.of(), Map.of(), "read", false, "ok")).isNotEqualTo(base);
        assertThat(chain.canonical(1, id, ts, "POLICY", Map.of(), Map.of(), "read", true, null)).isNotEqualTo(base);
    }

    @Test
    void hashDependsOnThePreviousHashSoEntriesAreLinked() {
        String c = canon(Map.of());
        String h1 = chain.hash(AuditChain.GENESIS, c);
        String h2 = chain.hash(h1, c);
        assertThat(h1).hasSize(64).isNotEqualTo(h2);
        assertThat(chain.hash(AuditChain.GENESIS, c)).isEqualTo(h1);   // deterministic
    }

    @Test
    void hashDependsOnTheSecretKey() {
        AuditChain other = new AuditChain(new AuditProperties("a-completely-different-key-a-completely-different"));
        String c = canon(Map.of());
        assertThat(other.hash(AuditChain.GENESIS, c)).isNotEqualTo(chain.hash(AuditChain.GENESIS, c));
    }

    @Test
    void equalComparesContentAndHandlesNulls() {
        assertThat(AuditChain.equal("abc", "abc")).isTrue();
        assertThat(AuditChain.equal("abc", "abd")).isFalse();
        assertThat(AuditChain.equal(null, "abc")).isFalse();
    }
}
