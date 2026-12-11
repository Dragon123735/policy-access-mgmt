package com.example.pac.web;

import com.example.pac.domain.Policy;
import com.example.pac.dto.Dtos.PolicyRequest;
import com.example.pac.dto.Dtos.PolicyResponse;
import com.example.pac.service.PolicyService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.net.URI;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** Admin-only (enforced in SecurityConfig: role ADMIN). */
@RestController
@RequestMapping("/api/v1/policies")
@Tag(name = "Policies (admin)")
@SecurityRequirement(name = "bearerAuth")
public class PolicyController {

    private final PolicyService service;

    public PolicyController(PolicyService service) {
        this.service = service;
    }

    @GetMapping
    @Operation(summary = "List policies")
    public List<PolicyResponse> list() {
        return service.list().stream().map(PolicyResponse::from).toList();
    }

    @GetMapping("/{id}")
    @Operation(summary = "Get a policy")
    public PolicyResponse get(@PathVariable UUID id) {
        return PolicyResponse.from(service.get(id));
    }

    @PostMapping
    @Operation(summary = "Create a policy and push it to OPA")
    public ResponseEntity<PolicyResponse> create(@Valid @RequestBody PolicyRequest request) {
        Policy created = service.create(request);
        return ResponseEntity.created(URI.create("/api/v1/policies/" + created.getId()))
                .body(PolicyResponse.from(created));
    }

    @PutMapping("/{id}")
    @Operation(summary = "Update a policy (bumps version) and push it to OPA")
    public PolicyResponse update(@PathVariable UUID id, @Valid @RequestBody PolicyRequest request) {
        return PolicyResponse.from(service.update(id, request));
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Operation(summary = "Delete a policy and remove it from OPA")
    public void delete(@PathVariable UUID id) {
        service.delete(id);
    }
}
