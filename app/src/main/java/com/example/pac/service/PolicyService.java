package com.example.pac.service;

import com.example.pac.domain.Policy;
import com.example.pac.dto.Dtos.PolicyRequest;
import com.example.pac.exception.Exceptions.ConflictException;
import com.example.pac.exception.Exceptions.NotFoundException;
import com.example.pac.opa.PolicyEngine;
import com.example.pac.repository.PolicyRepository;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Policy CRUD. PostgreSQL is the system of record; OPA is a derived cache of it.
 * Writes are ordered DB-then-OPA inside one transaction: if OPA rejects the Rego (or is down)
 * the exception rolls the DB change back, so the two cannot drift on the failure path we can
 * detect. (The remaining gap - commit failing after OPA succeeded - is healed by the startup
 * sync; see README "Design decisions".)
 */
@Service
public class PolicyService {

    private static final Logger log = LoggerFactory.getLogger(PolicyService.class);

    private final PolicyRepository repository;
    private final PolicyEngine engine;

    public PolicyService(PolicyRepository repository, PolicyEngine engine) {
        this.repository = repository;
        this.engine = engine;
    }

    @Transactional(readOnly = true)
    public List<Policy> list() {
        return repository.findAll(Sort.by("name"));
    }

    @Transactional(readOnly = true)
    public Policy get(UUID id) {
        return repository.findById(id).orElseThrow(() -> new NotFoundException("Policy not found: " + id));
    }

    @Transactional
    public Policy create(PolicyRequest request) {
        if (repository.existsByName(request.name())) {
            throw new ConflictException("A policy named '" + request.name() + "' already exists");
        }
        Policy saved = repository.saveAndFlush(new Policy(request.name(), request.description(), request.regoCode()));
        engine.putPolicy(saved.getId().toString(), saved.getRegoCode());
        return saved;
    }

    @Transactional
    public Policy update(UUID id, PolicyRequest request) {
        Policy policy = get(id);
        if (repository.existsByNameAndIdNot(request.name(), id)) {
            throw new ConflictException("A policy named '" + request.name() + "' already exists");
        }
        policy.update(request.name(), request.description(), request.regoCode());
        Policy saved = repository.saveAndFlush(policy);
        engine.putPolicy(saved.getId().toString(), saved.getRegoCode());
        return saved;
    }

    @Transactional
    public void delete(UUID id) {
        Policy policy = get(id);
        repository.delete(policy);
        repository.flush();
        engine.deletePolicy(id.toString());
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
