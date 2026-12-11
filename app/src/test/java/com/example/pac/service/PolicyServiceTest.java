package com.example.pac.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.example.pac.domain.Policy;
import com.example.pac.dto.Dtos.PolicyRequest;
import com.example.pac.exception.Exceptions.ConflictException;
import com.example.pac.exception.Exceptions.InvalidPolicyException;
import com.example.pac.exception.Exceptions.NotFoundException;
import com.example.pac.opa.PolicyEngine;
import com.example.pac.repository.PolicyRepository;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.test.util.ReflectionTestUtils;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class PolicyServiceTest {

    @Mock PolicyRepository repository;
    @Mock PolicyEngine engine;
    PolicyService service;

    private final PolicyRequest request = new PolicyRequest("p1", "desc", "package authz\nallow := true");

    @BeforeEach
    void setUp() {
        service = new PolicyService(repository, engine);
        // Simulate JPA assigning an id on save.
        when(repository.saveAndFlush(any(Policy.class))).thenAnswer(inv -> {
            Policy p = inv.getArgument(0);
            if (p.getId() == null) {
                ReflectionTestUtils.setField(p, "id", UUID.randomUUID());
            }
            return p;
        });
    }

    @Test
    void createPersistsThenPushesRegoToOpaUsingThePolicyId() {
        Policy created = service.create(request);

        assertThat(created.getVersion()).isEqualTo(1);
        verify(engine).putPolicy(created.getId().toString(), request.regoCode());
    }

    @Test
    void createRejectsDuplicateNameWithoutTouchingOpa() {
        when(repository.existsByName("p1")).thenReturn(true);

        assertThatThrownBy(() -> service.create(request)).isInstanceOf(ConflictException.class);
        verify(engine, never()).putPolicy(anyString(), anyString());
    }

    @Test
    void createPropagatesOpaRejectionSoTheTransactionRollsBack() {
        doThrow(new InvalidPolicyException("rego_parse_error")).when(engine).putPolicy(anyString(), anyString());

        assertThatThrownBy(() -> service.create(request))
                .isInstanceOf(InvalidPolicyException.class)
                .hasMessage("rego_parse_error");
    }

    @Test
    void updateBumpsVersionAndPushesNewRego() {
        UUID id = UUID.randomUUID();
        Policy existing = new Policy("p1", "old", "package authz");
        ReflectionTestUtils.setField(existing, "id", id);
        when(repository.findById(id)).thenReturn(Optional.of(existing));

        Policy updated = service.update(id, request);

        assertThat(updated.getVersion()).isEqualTo(2);
        assertThat(updated.getRegoCode()).isEqualTo(request.regoCode());
        verify(engine).putPolicy(id.toString(), request.regoCode());
    }

    @Test
    void updateRejectsNameOwnedByAnotherPolicy() {
        UUID id = UUID.randomUUID();
        when(repository.findById(id)).thenReturn(Optional.of(new Policy("x", null, "package authz")));
        when(repository.existsByNameAndIdNot("p1", id)).thenReturn(true);

        assertThatThrownBy(() -> service.update(id, request)).isInstanceOf(ConflictException.class);
    }

    @Test
    void getUnknownIdThrowsNotFound() {
        UUID id = UUID.randomUUID();
        when(repository.findById(id)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.get(id)).isInstanceOf(NotFoundException.class);
    }

    @Test
    void deleteRemovesFromDatabaseAndOpa() {
        UUID id = UUID.randomUUID();
        Policy existing = new Policy("p1", null, "package authz");
        ReflectionTestUtils.setField(existing, "id", id);
        when(repository.findById(id)).thenReturn(Optional.of(existing));

        service.delete(id);

        verify(repository).delete(existing);
        verify(engine).deletePolicy(id.toString());
    }

    @Test
    void syncContinuesPastAPolicyOpaRejects() {
        Policy good = new Policy("good", null, "package authz");
        Policy bad = new Policy("bad", null, "garbage");
        ReflectionTestUtils.setField(good, "id", UUID.randomUUID());
        ReflectionTestUtils.setField(bad, "id", UUID.randomUUID());
        when(repository.findAll()).thenReturn(java.util.List.of(bad, good));
        doThrow(new InvalidPolicyException("nope")).when(engine).putPolicy(bad.getId().toString(), "garbage");

        assertThat(service.syncAllToEngine()).isEqualTo(1);
        verify(engine).putPolicy(good.getId().toString(), "package authz");
    }
}
