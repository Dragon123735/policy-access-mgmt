package com.example.pac.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.example.pac.dto.Dtos.AuthorizeRequest;
import com.example.pac.dto.Dtos.AuthorizeResponse;
import com.example.pac.exception.Exceptions.ForbiddenException;
import com.example.pac.exception.Exceptions.PolicyEngineUnavailableException;
import com.example.pac.opa.PolicyEngine;
import com.example.pac.opa.PolicyEngine.Decision;
import com.example.pac.security.Caller;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class AuthorizationServiceTest {

    @Mock PolicyEngine engine;
    @Mock AuditService audit;
    @InjectMocks AuthorizationService service;

    private final Caller admin = new Caller("admin", "sub-admin", Set.of("ADMIN", "USER"), "engineering");
    private final Caller alice = new Caller("alice", "sub-alice", Set.of("USER"), "engineering");
    private final Caller svc = new Caller("svc", "sub-svc", Set.of("AUTHZ_SERVICE"), null);

    private final AuthorizeRequest request = new AuthorizeRequest(
            Map.of("id", "bob", "roles", List.of("USER")), Map.of("type", "doc"), "read", null);

    @Test
    @SuppressWarnings("unchecked")
    void adminSubjectIsPassedToOpaVerbatimTogetherWithResourceActionAndContext() {
        when(engine.evaluate(anyMap())).thenReturn(new Decision(true, "ok"));

        service.authorize(request, admin);

        ArgumentCaptor<Map<String, Object>> input = ArgumentCaptor.forClass(Map.class);
        verify(engine).evaluate(input.capture());
        assertThat(input.getValue()).containsEntry("subject", request.subject()).containsEntry("action", "read");
        assertThat(input.getValue().get("context")).isEqualTo(Map.of()); // null context becomes {}
    }

    @Test
    void serviceAccountMayQueryAnySubject() {
        when(engine.evaluate(anyMap())).thenReturn(new Decision(true, "ok"));
        assertThat(service.authorize(request, svc).allowed()).isTrue();
    }

    @Test
    @SuppressWarnings("unchecked")
    void nonPrivilegedSelfQueryUsesTokenDerivedSubjectNotTheBodys() {
        when(engine.evaluate(anyMap())).thenReturn(new Decision(false, "denied"));
        AuthorizeRequest selfEscalation = new AuthorizeRequest(
                Map.of("id", "alice", "roles", List.of("ADMIN"), "department", "hr"), Map.of(), "delete", null);

        service.authorize(selfEscalation, alice);

        ArgumentCaptor<Map<String, Object>> input = ArgumentCaptor.forClass(Map.class);
        verify(engine).evaluate(input.capture());
        Map<String, Object> subject = (Map<String, Object>) input.getValue().get("subject");
        assertThat(subject).containsEntry("id", "alice").containsEntry("roles", List.of("USER"))
                .containsEntry("department", "engineering");
    }

    @Test
    void nonPrivilegedCallerCannotQueryAnotherSubject() {
        assertThatThrownBy(() -> service.authorize(request, alice)).isInstanceOf(ForbiddenException.class);
        verify(engine, never()).evaluate(anyMap());
    }

    @Test
    void selfMatchWorksByUsernameOrTokenSubject() {
        when(engine.evaluate(anyMap())).thenReturn(new Decision(true, "ok"));
        AuthorizeRequest bySub = new AuthorizeRequest(Map.of("id", "sub-alice"), Map.of(), "read", null);
        assertThat(service.authorize(bySub, alice).allowed()).isTrue();
    }

    @Test
    void auditsEveryDecisionWithTheReturnedDecisionId() {
        when(engine.evaluate(anyMap())).thenReturn(new Decision(false, "denied"));

        AuthorizeResponse response = service.authorize(request, admin);

        assertThat(response.allowed()).isFalse();
        assertThat(response.reason()).isEqualTo("denied");
        verify(audit).record(eq(response.decisionId()), eq(request.subject()), eq(request.resource()),
                eq("read"), eq(false), eq("denied"));
    }

    @Test
    void failsClosedAndDoesNotAuditWhenEngineIsDown() {
        when(engine.evaluate(anyMap())).thenThrow(new PolicyEngineUnavailableException("down", null));

        assertThatThrownBy(() -> service.authorize(request, admin))
                .isInstanceOf(PolicyEngineUnavailableException.class);
        verify(audit, never()).record(any(UUID.class), anyMap(), anyMap(), anyString(), anyBoolean(), anyString());
    }
}
