package com.example.pac.service;

import com.example.pac.domain.Policy;
import com.example.pac.exception.Exceptions.ConflictException;
import com.example.pac.exception.Exceptions.NotFoundException;
import com.example.pac.opa.PolicyEngine;
import com.example.pac.policy.PolicyVersion;
import com.example.pac.policy.PolicyVersionRepository;
import com.example.pac.repository.PolicyRepository;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The policy catalogue: reads, plus the low-level "apply" operations that ChangeRequestService calls once
 * a change has been approved. PostgreSQL is the system of record; OPA is a derived cache of it.
 *
 * <p>Each apply writes the DB (policy row + an immutable version row) and then pushes to OPA, all in one
 * transaction: if OPA rejects the Rego or is down, the exception rolls the DB back, so an invalid policy
 * can never become the stored "active" one. The residual gap (commit failing after OPA accepted the push)
 * is healed by the startup sync.
 */
@Service
public class PolicyService {

    private static final Logger log = LoggerFactory.getLogger(PolicyService.class);

    private final PolicyRepository repository;
    private final PolicyVersionRepository versions;
    private final PolicyEngine engine;

    public PolicyService(PolicyRepository repository, PolicyVersionRepository versions, PolicyEngine engine) {
        this.repository = repository;
        this.versions = versions;
        this.engine = engine;
    }

    // ---- reads --------------------------------------------------------------------------------------

    @Transactional(readOnly = true)
    public List<Policy> list() {
        return repository.findAll(Sort.by("name"));
    }

    @Transactional(readOnly = true)
    public Policy get(UUID id) {
        return repository.findById(id).orElseThrow(() -> new NotFoundException("Policy not found: " + id));
    }

    @Transactional(readOnly = true)
    public List<PolicyVersion> versions(UUID policyId) {
        List<PolicyVersion> all = versions.findByPolicyIdOrderByVersionDesc(policyId);
        if (all.isEmpty()) {
            throw new NotFoundException("Policy not found: " + policyId);
        }
        return all;
    }

    @Transactional(readOnly = true)
    public PolicyVersion version(UUID policyId, int version) {
        return versions.findByPolicyIdAndVersion(policyId, version)
                .orElseThrow(() -> new NotFoundException("Policy " + policyId + " has no version " + version));
    }

    // ---- apply (called only for approved changes) -----------------------------------------------------

    @Transactional
    public Policy applyCreate(String name, String description, String rego, String by, UUID changeRequestId) {
        if (repository.existsByName(name)) {
            throw new ConflictException("A policy named '" + name + "' already exists");
        }
        Policy saved = repository.saveAndFlush(new Policy(name, description, rego));
        versions.save(new PolicyVersion(saved.getId(), saved.getVersion(), name, description, rego, by, changeRequestId));
        engine.putPolicy(saved.getId().toString(), rego);
        return saved;
    }

    /** @param policy must already be loaded with a row lock (PolicyRepository#findForUpdate) */
    @Transactional
    public Policy applyUpdate(Policy policy, String name, String description, String rego, String by, UUID changeRequestId) {
        if (repository.existsByNameAndIdNot(name, policy.getId())) {
            throw new ConflictException("A policy named '" + name + "' already exists");
        }
        policy.update(name, description, rego);
        Policy saved = repository.saveAndFlush(policy);
        versions.save(new PolicyVersion(saved.getId(), saved.getVersion(), name, description, rego, by, changeRequestId));
        engine.putPolicy(saved.getId().toString(), rego);
        return saved;
    }

    @Transactional
    public void applyDelete(Policy policy) {
        repository.delete(policy);       // version history is kept (no FK) for audit
        repository.flush();
        engine.deletePolicy(policy.getId().toString());
    }

    /** Bootstrap helper: stores a sample policy as version 1 authored by "system". Does not touch OPA. */
    @Transactional
    public Policy seed(String name, String description, String rego) {
        Policy saved = repository.saveAndFlush(new Policy(name, description, rego));
        versions.save(new PolicyVersion(saved.getId(), saved.getVersion(), name, description, rego, "system", null));
        return saved;
    }

    /** Pushes every stored policy to OPA. Used at startup; one bad policy does not block the rest. */
    @Transactional(readOnly = true)
    public int syncAllToEngine() {
        int ok = 0;
        for (Policy p : repository.findAll()) {
            try {
                engine.putPolicy(p.getId().toString(), p.getRegoCode());
                ok++;
            } catch (RuntimeException e) {
                log.error("Failed to sync policy '{}' ({}) to OPA: {}", p.getName(), p.getId(), e.getMessage());
            }
        }
        return ok;
    }
}
