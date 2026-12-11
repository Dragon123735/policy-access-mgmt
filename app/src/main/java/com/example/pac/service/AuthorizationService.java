package com.example.pac.service;

import com.example.pac.dto.Dtos.AuthorizeRequest;
import com.example.pac.dto.Dtos.AuthorizeResponse;
import com.example.pac.opa.PolicyEngine;
import com.example.pac.opa.PolicyEngine.Decision;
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
     * Evaluates the request and writes an audit record. If OPA is down the exception propagates
     * (-> 503, nothing is allowed). If the audit write fails the request also fails: an
     * authorization decision that cannot be audited is not returned.
     */
    public AuthorizeResponse authorize(AuthorizeRequest request, String requestedBy) {
        Map<String, Object> input = new HashMap<>();
        input.put("subject", request.subject());
        input.put("resource", request.resource());
        input.put("action", request.action());
        input.put("context", request.context() != null ? request.context() : Map.of());

        Decision decision = engine.evaluate(input);
        UUID decisionId = UUID.randomUUID();

        audit.record(decisionId, request.subject(), request.resource(), request.action(),
                decision.allowed(), decision.reason());
        log.info("decision={} allowed={} action={} requested_by={}",
                decisionId, decision.allowed(), request.action(), requestedBy);

        return new AuthorizeResponse(decision.allowed(), decision.reason(), decisionId);
    }
}
