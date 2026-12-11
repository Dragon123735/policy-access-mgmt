package com.example.pac.service;

import com.example.pac.dto.Dtos.AuthorizeRequest;
import com.example.pac.dto.Dtos.AuthorizeResponse;
import com.example.pac.exception.Exceptions.ForbiddenException;
import com.example.pac.opa.PolicyEngine;
import com.example.pac.opa.PolicyEngine.Decision;
import com.example.pac.security.Caller;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
public class AuthorizationService {

    private static final Logger log = LoggerFactory.getLogger(AuthorizationService.class);

    private final PolicyEngine engine;
    private final AuditService audit;

    public AuthorizationService(PolicyEngine engine, AuditService audit) {
        this.engine = engine;
        this.audit = audit;
    }

    /**
     * Evaluates the request and writes an audit record.
     *
     * <p><b>Who may ask about whom.</b> ADMINs and service accounts (role AUTHZ_SERVICE) may query any
     * subject. Everyone else may only query themselves, and for them the subject document is
     * <i>rebuilt from the verified token</i> (id, roles, department) - whatever roles or attributes
     * the request body claims are ignored. Otherwise a USER could send {@code "roles":["ADMIN"]}
     * about themselves and be told "allowed".
     *
     * <p>If OPA is down the exception propagates (-> 503, nothing is allowed). If the audit write
     * fails the request also fails: a decision that cannot be audited is not returned.
     */
    public AuthorizeResponse authorize(AuthorizeRequest request, Caller caller) {
        Map<String, Object> subject = request.subject();
        if (!caller.mayQueryAnySubject()) {
            if (!caller.isSelf(request.subject().get("id"))) {
                throw new ForbiddenException(
                        "You may only query your own subject (subject.id must be '" + caller.username() + "')");
            }
            subject = caller.asSubject();
        }

        Map<String, Object> input = new HashMap<>();
        input.put("subject", subject);
        input.put("resource", request.resource());
        input.put("action", request.action());
        input.put("context", request.context() != null ? request.context() : Map.of());

        Decision decision = engine.evaluate(input);
        UUID decisionId = UUID.randomUUID();

        audit.record(decisionId, subject, request.resource(), request.action(),
                decision.allowed(), decision.reason());
        log.info("decision={} allowed={} action={} requested_by={}",
                decisionId, decision.allowed(), request.action(), caller.username());

        return new AuthorizeResponse(decision.allowed(), decision.reason(), decisionId);
    }
}
