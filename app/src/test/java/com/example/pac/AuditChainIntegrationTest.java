package com.example.pac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.pac.support.AbstractIntegrationTest;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import jakarta.persistence.EntityManager;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

/**
 * The audit log is a keyed hash chain. These tests tamper with the database directly (as an attacker
 * with SQL access would) and require /audit/verify to notice. Tampering tests run in a rolled-back
 * transaction so the shared database stays intact for other tests.
 */
class AuditChainIntegrationTest extends AbstractIntegrationTest {

    @Autowired JdbcTemplate jdbc;
    @Autowired EntityManager em;

    private void decide(int n) throws Exception {
        for (int i = 0; i < n; i++) {
            mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, adminToken())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"subject\":{\"id\":\"chain-" + UUID.randomUUID() + "\"},\"resource\":{\"type\":\"doc\",\"n\":" + i
                                    + ".5},\"action\":\"read\"}"))
                    .andExpect(status().isOk());
        }
    }

    private JsonNode verify(String query) throws Exception {
        return json.readTree(mvc.perform(get("/api/v1/audit/verify" + query).header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }

    private JsonNode head() throws Exception {
        return json.readTree(mvc.perform(get("/api/v1/audit/head").header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }

    @Test
    void anUntouchedChainVerifies() throws Exception {
        decide(5);
        JsonNode r = verify("");
        assertThat(r.get("valid").asBoolean()).as(r.toString()).isTrue();
        assertThat(r.get("entries_checked").asInt()).isGreaterThanOrEqualTo(5);
    }

    @Test
    void entriesAreLinkedByPreviousHashAndSequence() throws Exception {
        decide(3);
        var rows = jdbc.queryForList("select seq, prev_hash, hash from audit_logs where hash is not null order by seq desc limit 3");
        assertThat(rows.get(0).get("prev_hash")).isEqualTo(rows.get(1).get("hash"));
        assertThat(rows.get(1).get("prev_hash")).isEqualTo(rows.get(2).get("hash"));
        assertThat(((Number) rows.get(0).get("seq")).longValue()).isEqualTo(((Number) rows.get(2).get("seq")).longValue() + 2);
    }

    @Test
    void concurrentWritersStillProduceOneUnbrokenChain() throws Exception {
        var pool = java.util.concurrent.Executors.newFixedThreadPool(6);
        try {
            var futures = new java.util.ArrayList<java.util.concurrent.Future<?>>();
            for (int t = 0; t < 6; t++) {
                futures.add(pool.submit(() -> { decide(5); return null; }));
            }
            for (var f : futures) f.get();
        } finally {
            pool.shutdown();
        }
        assertThat(verify("").get("valid").asBoolean()).isTrue();
    }

    @Test
    @Transactional
    void editingAnEntryIsDetectedAsAHashMismatch() throws Exception {
        decide(3);
        disableImmutabilityTrigger();
        tamper("update audit_logs set allowed = not allowed where seq = (select max(seq) - 1 from audit_logs)");

        JsonNode r = verify("");
        assertThat(r.get("valid").asBoolean()).isFalse();
        assertThat(r.get("reason").asText()).containsIgnoringCase("hash mismatch");
        assertThat(r.get("failed_seq").asLong()).isPositive();
    }

    @Test
    @Transactional
    void deletingAnEntryFromTheMiddleIsDetectedAsAGap() throws Exception {
        decide(4);
        disableImmutabilityTrigger();
        tamper("delete from audit_logs where seq = (select max(seq) - 1 from audit_logs)");

        JsonNode r = verify("");
        assertThat(r.get("valid").asBoolean()).isFalse();
        assertThat(r.get("reason").asText()).containsIgnoringCase("missing");
    }

    @Test
    @Transactional
    void anEntryForgedWithoutTheKeyIsDetected() throws Exception {
        decide(2);
        disableImmutabilityTrigger();
        // Attacker appends a plausible row with a hash computed without the HMAC key.
        tamper("""
            insert into audit_logs (id, decision_id, kind, subject, resource, action, allowed, reason, timestamp, seq, prev_hash, hash)
            select gen_random_uuid(), gen_random_uuid(), 'POLICY', '{"id":"mallory"}'::jsonb, '{}'::jsonb, 'read', true, 'forged', now(),
                   max(seq) + 1, (select hash from audit_logs order by seq desc limit 1), repeat('a', 64)
            from audit_logs""");

        JsonNode r = verify("");
        assertThat(r.get("valid").asBoolean()).isFalse();
        assertThat(r.get("reason").asText()).containsIgnoringCase("hash mismatch");
    }

    @Test
    @Transactional
    void truncatingTheTailPassesPlainVerifyButFailsAgainstARecordedCheckpoint() throws Exception {
        decide(3);
        JsonNode checkpoint = head();
        long seq = checkpoint.get("seq").asLong();
        String hash = checkpoint.get("hash").asText();
        assertThat(verify("?expected_seq=" + seq + "&expected_hash=" + hash).get("valid").asBoolean()).isTrue();

        disableImmutabilityTrigger();
        tamper("delete from audit_logs where seq = (select max(seq) from audit_logs)");

        assertThat(verify("").get("valid").asBoolean()).as("a bare chain cannot reveal missing tail entries").isTrue();
        JsonNode r = verify("?expected_seq=" + seq + "&expected_hash=" + hash);
        assertThat(r.get("valid").asBoolean()).isFalse();
        assertThat(r.get("reason").asText()).containsIgnoringCase("truncat");
    }

    @Test
    void theDatabaseRefusesToUpdateOrDeleteAuditRowsEvenForTheApplicationUser() throws Exception {
        decide(1);
        assertThatThrownBy(() -> jdbc.update("update audit_logs set reason = 'x'")).isInstanceOf(DataAccessException.class)
                .hasMessageContaining("append-only");
        assertThatThrownBy(() -> jdbc.update("delete from audit_logs")).isInstanceOf(DataAccessException.class)
                .hasMessageContaining("append-only");
    }

    @Test
    void verifyAndHeadRequireAdmin() throws Exception {
        mvc.perform(get("/api/v1/audit/verify").header(HttpHeaders.AUTHORIZATION, userToken())).andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/audit/head")).andExpect(status().isUnauthorized());
    }

    @Test
    void checkpointParametersMustComeTogether() throws Exception {
        mvc.perform(get("/api/v1/audit/verify?expected_seq=1").header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isBadRequest());
    }

    /** Pending JPA writes must reach the DB before raw SQL runs, and cached entities must not mask the tampering. */
    private void disableImmutabilityTrigger() {
        em.flush();
        jdbc.execute("alter table audit_logs disable trigger audit_logs_immutable");
    }

    private void tamper(String sql) {
        jdbc.update(sql);
        em.clear();
    }
}
