package com.example.pac.policy;

import com.example.pac.config.PolicyProperties;
import com.example.pac.domain.Policy;
import com.example.pac.dto.Dtos.PolicyRequest;
import com.example.pac.exception.Exceptions.BadRequestException;
import com.example.pac.exception.Exceptions.ConflictException;
import com.example.pac.exception.Exceptions.ForbiddenException;
import com.example.pac.exception.Exceptions.NotFoundException;
import com.example.pac.policy.PolicyDtos.DiffResponse;
import com.example.pac.repository.PolicyRepository;
import com.example.pac.security.Caller;
import com.example.pac.service.PolicyService;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The two-person rule. Nobody changes a policy directly: an ADMIN files a change request, a DIFFERENT
 * ADMIN approves it, and only then is it applied (DB + OPA, atomically). Guarantees:
 * <ul>
 *   <li>requester != approver (checked on the verified token identity);</li>
 *   <li>a request can be decided exactly once (row lock + status check), so two approvers racing cannot
 *       apply it twice;</li>
 *   <li>a request is bound to the policy version it was written against; if the policy changed in the
 *       meantime, approval fails with 409 instead of silently overwriting the newer change;</li>
 *   <li>the Rego is compile-checked (against the full active set, in the sandbox OPA) at request time
 *       AND again by the live OPA at approval time.</li>
 * </ul>
 */
@Service
public class ChangeRequestService {

    private final ChangeRequestRepository requests;
    private final PolicyRepository policies;
    private final PolicyService policyService;
    private final PolicySandbox sandbox;
    private final PolicyProperties props;

    public ChangeRequestService(ChangeRequestRepository requests, PolicyRepository policies,
                                PolicyService policyService, PolicySandbox sandbox, PolicyProperties props) {
        this.requests = requests;
        this.policies = policies;
        this.policyService = policyService;
        this.sandbox = sandbox;
        this.props = props;
    }

    // ---- filing requests -------------------------------------------------------------------------------

    @Transactional
    public ChangeRequest requestCreate(PolicyRequest r, Caller caller) {
        if (policies.existsByName(r.name())) {
            throw new ConflictException("A policy named '" + r.name() + "' already exists");
        }
        sandbox.validate(null, r.regoCode());
        return submit(new ChangeRequest(ChangeType.CREATE, null, r.name(), r.description(), r.regoCode(),
                null, null, caller.username()), caller);
    }

    @Transactional
    public ChangeRequest requestUpdate(UUID policyId, PolicyRequest r, Caller caller) {
        Policy p = policies.findById(policyId).orElseThrow(() -> new NotFoundException("Policy not found: " + policyId));
        if (policies.existsByNameAndIdNot(r.name(), policyId)) {
            throw new ConflictException("A policy named '" + r.name() + "' already exists");
        }
        sandbox.validate(policyId, r.regoCode());
        return submit(new ChangeRequest(ChangeType.UPDATE, policyId, r.name(), r.description(), r.regoCode(),
                null, p.getVersion(), caller.username()), caller);
    }

    @Transactional
    public ChangeRequest requestDelete(UUID policyId, Caller caller) {
        Policy p = policies.findById(policyId).orElseThrow(() -> new NotFoundException("Policy not found: " + policyId));
        return submit(new ChangeRequest(ChangeType.DELETE, policyId, p.getName(), null, null,
                null, p.getVersion(), caller.username()), caller);
    }

    /** Roll back = append a NEW version whose content equals an old one. History is never rewritten. */
    @Transactional
    public ChangeRequest requestRollback(UUID policyId, int targetVersion, Caller caller) {
        Policy p = policies.findById(policyId).orElseThrow(() -> new NotFoundException("Policy not found: " + policyId));
        if (targetVersion == p.getVersion()) {
            throw new BadRequestException("Policy is already at version " + targetVersion);
        }
        PolicyVersion v = policyService.version(policyId, targetVersion);
        sandbox.validate(policyId, v.getRegoCode());
        return submit(new ChangeRequest(ChangeType.ROLLBACK, policyId, v.getName(), v.getDescription(), v.getRegoCode(),
                targetVersion, p.getVersion(), caller.username()), caller);
    }

    private ChangeRequest submit(ChangeRequest cr, Caller caller) {
        ChangeRequest saved = requests.save(cr);
        if (!props.twoPersonRule()) {
            return decideAndApply(saved, caller, "auto-approved: two-person rule disabled");
        }
        return saved;
    }

    // ---- deciding --------------------------------------------------------------------------------------

    @Transactional
    public ChangeRequest approve(UUID id, String comment, Caller caller) {
        ChangeRequest cr = lock(id);
        if (props.twoPersonRule() && cr.getRequestedBy().equals(caller.username())) {
            throw new ForbiddenException("Two-person rule: a change cannot be approved by the person who requested it");
        }
        return decideAndApply(cr, caller, comment);
    }

    @Transactional
    public ChangeRequest reject(UUID id, String comment, Caller caller) {
        ChangeRequest cr = lock(id);
        if (cr.getRequestedBy().equals(caller.username())) {
            throw new ForbiddenException("You filed this request; use cancel to withdraw it");
        }
        cr.decide(ChangeStatus.REJECTED, caller.username(), comment);
        return cr;
    }

    @Transactional
    public ChangeRequest cancel(UUID id, String comment, Caller caller) {
        ChangeRequest cr = lock(id);
        if (!cr.getRequestedBy().equals(caller.username())) {
            throw new ForbiddenException("Only the requester can cancel a change request");
        }
        cr.decide(ChangeStatus.CANCELLED, caller.username(), comment);
        return cr;
    }

    private ChangeRequest lock(UUID id) {
        ChangeRequest cr = requests.findForUpdate(id).orElseThrow(() -> new NotFoundException("Change request not found: " + id));
        if (cr.getStatus() != ChangeStatus.PENDING) {
            throw new ConflictException("Change request already " + cr.getStatus().name().toLowerCase());
        }
        return cr;
    }

    private ChangeRequest decideAndApply(ChangeRequest cr, Caller approver, String comment) {
        switch (cr.getType()) {
            case CREATE -> {
                Policy p = policyService.applyCreate(cr.getName(), cr.getDescription(), cr.getRegoCode(),
                        cr.getRequestedBy(), cr.getId());
                cr.applied(p.getId(), p.getVersion());
            }
            case UPDATE, ROLLBACK -> {
                Policy p = lockPolicyAtBaseVersion(cr);
                Policy updated = policyService.applyUpdate(p, cr.getName(), cr.getDescription(), cr.getRegoCode(),
                        cr.getRequestedBy(), cr.getId());
                cr.applied(updated.getId(), updated.getVersion());
            }
            case DELETE -> {
                Policy p = lockPolicyAtBaseVersion(cr);
                policyService.applyDelete(p);
                cr.applied(p.getId(), p.getVersion());
            }
        }
        cr.decide(ChangeStatus.APPROVED, approver.username(), comment);
        return cr;
    }

    private Policy lockPolicyAtBaseVersion(ChangeRequest cr) {
        Policy p = policies.findForUpdate(cr.getPolicyId())
                .orElseThrow(() -> new ConflictException("The policy no longer exists"));
        if (cr.getBaseVersion() != null && p.getVersion() != cr.getBaseVersion()) {
            throw new ConflictException("Policy changed since this request was filed (request is based on v"
                    + cr.getBaseVersion() + ", policy is now v" + p.getVersion() + "); file a new request");
        }
        return p;
    }

    // ---- reads -----------------------------------------------------------------------------------------

    @Transactional(readOnly = true)
    public List<ChangeRequest> list(ChangeStatus status) {
        return status == null ? requests.findTop200ByOrderByRequestedAtDesc()
                : requests.findTop200ByStatusOrderByRequestedAtDesc(status);
    }

    @Transactional(readOnly = true)
    public ChangeRequest get(UUID id) {
        return requests.findById(id).orElseThrow(() -> new NotFoundException("Change request not found: " + id));
    }

    /** What would this request change? Current policy text vs the proposed text. */
    @Transactional(readOnly = true)
    public DiffResponse diff(UUID id) {
        ChangeRequest cr = get(id);
        String current = "";
        if (cr.getPolicyId() != null) {
            current = policies.findById(cr.getPolicyId()).map(Policy::getRegoCode).orElse("");
        }
        String proposed = cr.getRegoCode() == null ? "" : cr.getRegoCode();
        LineDiff.Result d = LineDiff.diff(current, proposed);
        return new DiffResponse("current", "proposed", d.lines(), d.additions(), d.deletions());
    }
}
