package com.example.pac.policy;

import com.example.pac.domain.AuditLog;
import com.example.pac.domain.Policy;
import com.example.pac.opa.PolicyEngine;
import com.example.pac.opa.PolicyEngine.Decision;
import com.example.pac.policy.PolicyDtos.Flip;
import com.example.pac.policy.PolicyDtos.SimulationResponse;
import com.example.pac.repository.AuditLogRepository;
import com.example.pac.repository.PolicyRepository;
import com.example.pac.service.AdvisoryLock;
import com.example.pac.service.AuditService;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Safe experimentation with candidate policies. Everything runs against a SECOND OPA instance (the
 * "sandbox") that holds a copy of the active policy set, so live decisions are never touched:
 * <ol>
 *   <li><b>validate</b> - does the candidate compile together with all the other active policies?</li>
 *   <li><b>simulate</b> - replay the last N audited decisions with and without the candidate and report
 *       which ones would flip between allow and deny.</li>
 * </ol>
 * A Postgres advisory lock serialises sandbox use across application instances (the sandbox is shared
 * mutable state). The sandbox is restored to the active set afterwards.
 */
@Service
public class PolicySandbox {

    private static final Logger log = LoggerFactory.getLogger(PolicySandbox.class);
    static final long LOCK_KEY = 7001L;
    static final int MAX_FLIPS = 50;

    private final PolicyEngine sandbox;
    private final PolicyRepository policies;
    private final AuditLogRepository audit;
    private final AdvisoryLock lock;

    public PolicySandbox(@Qualifier("sandboxPolicyEngine") PolicyEngine sandbox, PolicyRepository policies,
                         AuditLogRepository audit, AdvisoryLock lock) {
        this.sandbox = sandbox;
        this.policies = policies;
        this.audit = audit;
        this.lock = lock;
    }

    /** Throws InvalidPolicyException (400) with OPA's compile errors if the candidate does not compile. */
    @Transactional
    public void validate(UUID replacing, String candidateRego) {
        Map<String, String> active = lockAndLoadActive();
        try {
            sandbox.putPolicy(candidateId(replacing), candidateRego);
        } finally {
            restore(active);
        }
    }

    @Transactional
    public SimulationResponse simulate(UUID replacing, String candidateRego, int limit) {
        Map<String, String> active = lockAndLoadActive();
        List<AuditLog> history = audit.findByKindOrderByTimestampDesc(AuditService.KIND_POLICY, PageRequest.of(0, limit));
        try {
            List<Decision> before = new ArrayList<>(history.size());
            for (AuditLog entry : history) {
                before.add(sandbox.evaluate(inputOf(entry)));
            }
            sandbox.putPolicy(candidateId(replacing), candidateRego);
            List<Decision> after = new ArrayList<>(history.size());
            for (AuditLog entry : history) {
                after.add(sandbox.evaluate(inputOf(entry)));
            }
            return compare(history, before, after);
        } finally {
            restore(active);
        }
    }

    // ---- package-private for unit tests ----------------------------------------------------------------

    static SimulationResponse compare(List<AuditLog> history, List<Decision> before, List<Decision> after) {
        int unchanged = 0;
        int newlyAllowed = 0;
        int newlyDenied = 0;
        List<Flip> flips = new ArrayList<>();
        boolean truncated = false;
        for (int i = 0; i < history.size(); i++) {
            Decision b = before.get(i);
            Decision a = after.get(i);
            if (b.allowed() == a.allowed()) {
                unchanged++;
                continue;
            }
            if (a.allowed()) newlyAllowed++; else newlyDenied++;
            if (flips.size() < MAX_FLIPS) {
                AuditLog e = history.get(i);
                flips.add(new Flip(e.getDecisionId(), e.getAction(), e.getSubject(), e.getResource(),
                        b.allowed(), a.allowed(), b.reason(), a.reason()));
            } else {
                truncated = true;
            }
        }
        Instant newest = history.isEmpty() ? null : history.get(0).getTimestamp();
        Instant oldest = history.isEmpty() ? null : history.get(history.size() - 1).getTimestamp();
        return new SimulationResponse(history.size(), unchanged, newlyAllowed, newlyDenied, flips, truncated, oldest, newest);
    }

    // ---- internals -------------------------------------------------------------------------------------

    private Map<String, String> lockAndLoadActive() {
        lock.acquire(LOCK_KEY);
        Map<String, String> active = new HashMap<>();
        for (Policy p : policies.findAll()) {
            active.put(p.getId().toString(), p.getRegoCode());
        }
        sandbox.replaceAll(active);
        return active;
    }

    private void restore(Map<String, String> active) {
        try {
            sandbox.replaceAll(active);
        } catch (RuntimeException e) {
            // The next use re-syncs the sandbox first, so a failed restore cannot leak into later results.
            log.warn("Could not restore sandbox OPA to the active policy set: {}", e.getMessage());
        }
    }

    /** Replace the policy being edited, or add a throwaway module for a brand-new policy. */
    private static String candidateId(UUID replacing) {
        return replacing != null ? replacing.toString() : "candidate-" + UUID.randomUUID();
    }

    private static Map<String, Object> inputOf(AuditLog entry) {
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("subject", entry.getSubject());
        input.put("resource", entry.getResource());
        input.put("action", entry.getAction());
        input.put("context", Map.of());
        return input;
    }
}
