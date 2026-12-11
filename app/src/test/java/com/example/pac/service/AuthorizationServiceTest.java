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
import com.example.pac.exception.Exceptions.PolicyEngineUnavailableException;
import com.example.pac.opa.PolicyEngine;
import com.example.pac.opa.PolicyEngine.Decision;
import java.util.Map;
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

    private final AuthorizeRequest request = new AuthorizeRequest(
            Map.of("id", "alice", "roles", java.util.List.of("USER")),
            Map.of("type", "doc"), "read", null);

    @Test
    @SuppressWarnings("unchecked")
    void sendsSubjectResourceActionContextAsOpaInput() {
        when(engine.evaluate(anyMap())).thenReturn(new Decision(true, "ok"));

        service.authorize(request, "caller");

        ArgumentCaptor<Map<String, Object>> input = ArgumentCaptor.forClass(Map.class);
        verify(engine).evaluate(input.capture());
        assertThat(input.getValue()).containsKeys("subject", "resource", "action", "context");
        assertThat(input.getValue()).containsEntry("action", "read");
        assertThat(input.getValue().get("context")).isEqualTo(Map.of()); // null context becomes {}
    }

    @Test
    void auditsEveryDecisionWithTheReturnedDecisionId() {
        when(engine.evaluate(anyMap())).thenReturn(new Decision(false, "denied"));

        AuthorizeResponse response = service.authorize(request, "caller");

        assertThat(response.allowed()).isFalse();
        assertThat(response.reason()).isEqualTo("denied");
        assertThat(response.decisionId()).isNotNull();
        verify(audit).record(eq(response.decisionId()), eq(request.subject()), eq(request.resource()),
                eq("read"), eq(false), eq("denied"));
    }

    @Test
    void failsClosedAndDoesNotAuditWhenEngineIsDown() {
        when(engine.evaluate(anyMap())).thenThrow(new PolicyEngineUnavailableException("down", null));

        assertThatThrownBy(() -> service.authorize(request, "caller"))
                .isInstanceOf(PolicyEngineUnavailableException.class);
        verify(audit, never()).record(any(UUID.class), anyMap(), anyMap(), anyString(), anyBoolean(), anyString());
    }
}
