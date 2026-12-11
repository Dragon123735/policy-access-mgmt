package com.example.pac.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.example.pac.domain.AuditLog;
import com.example.pac.domain.Policy;
import com.example.pac.exception.Exceptions.InvalidPolicyException;
import com.example.pac.opa.PolicyEngine;
import com.example.pac.policy.PolicyDtos.SimulationResponse;
import com.example.pac.repository.AuditLogRepository;
import com.example.pac.repository.PolicyRepository;
import com.example.pac.service.AdvisoryLock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.Pageable;
import org.springframework.test.util.ReflectionTestUtils;

class PolicySandboxTest {

    /** Tiny in-memory "OPA": a module containing the text ALLOW_ALL allows everything, DENY_ADMIN_X denies action x. */
    static final class FakeOpa implements PolicyEngine {
        final Map<String, String> modules = new LinkedHashMap<>();
        final List<String> log = new ArrayList<>();

        @Override public Decision evaluate(Map<String, Object> input) {
            boolean allow = modules.values().stream().anyMatch(m -> m.contains("ALLOW_ALL"))
                    || (modules.values().stream().anyMatch(m -> m.contains("ALLOW_READ")) && "read".equals(input.get("action")));
            return new Decision(allow, allow ? "fake allow" : "fake deny");
        }
        @Override public void putPolicy(String id, String rego) {
            log.add("put " + id);
            if (rego.contains("SYNTAX_ERROR")) throw new InvalidPolicyException("rego_parse_error");
            modules.put(id, rego);
        }
        @Override public void deletePolicy(String id) { log.add("delete " + id); modules.remove(id); }
        @Override public java.util.Set<String> listPolicyIds() { return new java.util.LinkedHashSet<>(modules.keySet()); }
    }

    private FakeOpa opa;
    private PolicyRepository policies;
    private AuditLogRepository audit;
    private PolicySandbox sandbox;
    private final UUID existingId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        opa = new FakeOpa();
        policies = mock(PolicyRepository.class);
        audit = mock(AuditLogRepository.class);
        Policy existing = new Policy("rbac", null, "ALLOW_READ");
        ReflectionTestUtils.setField(existing, "id", existingId);
        when(policies.findAll()).thenReturn(List.of(existing));
        sandbox = new PolicySandbox(opa, policies, audit, mock(AdvisoryLock.class));
    }

    private AuditLog decision(String action) {
        return new AuditLog(UUID.randomUUID(), "POLICY", Map.of("id", "u"), Map.of(), action, false, "x",
                Instant.now(), 1, "p", "h");
    }

    @Test
    void validateAcceptsGoodRegoAndRestoresTheSandbox() {
        sandbox.validate(existingId, "ALLOW_ALL");
        assertThat(opa.modules).containsOnlyKeys(existingId.toString());
        assertThat(opa.modules.get(existingId.toString())).isEqualTo("ALLOW_READ");   // original restored
    }

    @Test
    void validateRejectsBadRegoAndStillRestores() {
        assertThatThrownBy(() -> sandbox.validate(existingId, "SYNTAX_ERROR")).isInstanceOf(InvalidPolicyException.class);
        assertThat(opa.modules.get(existingId.toString())).isEqualTo("ALLOW_READ");
    }

    @Test
    void validateOfANewPolicyLeavesNoThrowawayModuleBehind() {
        sandbox.validate(null, "ALLOW_ALL");
        assertThat(opa.modules).containsOnlyKeys(existingId.toString());
    }

    @Test
    void simulateCountsDecisionsThatWouldFlip() {
        // Current policy allows only "read". Candidate allows everything => write/delete flip to allow.
        when(audit.findByKindOrderByTimestampDesc(any(), any(Pageable.class)))
                .thenReturn(List.of(decision("read"), decision("write"), decision("delete")));

        SimulationResponse r = sandbox.simulate(existingId, "ALLOW_ALL", 100);

        assertThat(r.evaluated()).isEqualTo(3);
        assertThat(r.unchanged()).isEqualTo(1);
        assertThat(r.newlyAllowed()).isEqualTo(2);
        assertThat(r.newlyDenied()).isZero();
        assertThat(r.flips()).extracting(PolicyDtos.Flip::action).containsExactlyInAnyOrder("write", "delete");
        assertThat(opa.modules.get(existingId.toString())).isEqualTo("ALLOW_READ");   // sandbox restored
    }

    @Test
    void simulateReportsNewlyDeniedWhenACandidateIsStricter() {
        when(audit.findByKindOrderByTimestampDesc(any(), any(Pageable.class))).thenReturn(List.of(decision("read")));
        SimulationResponse r = sandbox.simulate(existingId, "nothing allows", 10);
        assertThat(r.newlyDenied()).isEqualTo(1);
        assertThat(r.newlyAllowed()).isZero();
    }

    @Test
    void simulateOfABrokenCandidateFailsWithoutLeavingState() {
        when(audit.findByKindOrderByTimestampDesc(any(), any(Pageable.class))).thenReturn(List.of(decision("read")));
        assertThatThrownBy(() -> sandbox.simulate(existingId, "SYNTAX_ERROR", 10)).isInstanceOf(InvalidPolicyException.class);
        assertThat(opa.modules.get(existingId.toString())).isEqualTo("ALLOW_READ");
    }

    @Test
    void simulateWithNoHistoryIsAnEmptyResultNotAnError() {
        when(audit.findByKindOrderByTimestampDesc(any(), any(Pageable.class))).thenReturn(List.of());
        SimulationResponse r = sandbox.simulate(existingId, "ALLOW_ALL", 10);
        assertThat(r.evaluated()).isZero();
        assertThat(r.windowFrom()).isNull();
    }

    @Test
    void flipListIsCappedButCountsAreExact() {
        List<AuditLog> many = new ArrayList<>();
        for (int i = 0; i < PolicySandbox.MAX_FLIPS + 20; i++) many.add(decision("write"));
        when(audit.findByKindOrderByTimestampDesc(any(), any(Pageable.class))).thenReturn(many);

        SimulationResponse r = sandbox.simulate(existingId, "ALLOW_ALL", 500);

        assertThat(r.newlyAllowed()).isEqualTo(PolicySandbox.MAX_FLIPS + 20);
        assertThat(r.flips()).hasSize(PolicySandbox.MAX_FLIPS);
        assertThat(r.flipsTruncated()).isTrue();
    }
}
