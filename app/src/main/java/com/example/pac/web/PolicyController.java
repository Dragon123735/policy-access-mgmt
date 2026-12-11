package com.example.pac.web;

import com.example.pac.dto.Dtos.PolicyRequest;
import com.example.pac.dto.Dtos.PolicyResponse;
import com.example.pac.policy.ChangeRequestService;
import com.example.pac.policy.LineDiff;
import com.example.pac.policy.PolicyDtos.ChangeRequestResponse;
import com.example.pac.policy.PolicyDtos.DiffResponse;
import com.example.pac.policy.PolicyDtos.RollbackRequest;
import com.example.pac.policy.PolicyDtos.SimulateRequest;
import com.example.pac.policy.PolicyDtos.SimulationResponse;
import com.example.pac.policy.PolicyDtos.VersionDetail;
import com.example.pac.policy.PolicyDtos.VersionSummary;
import com.example.pac.policy.PolicySandbox;
import com.example.pac.policy.PolicyVersion;
import com.example.pac.security.Caller;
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
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Admin-only (SecurityConfig: role ADMIN). Reads are immediate; every write returns 202 Accepted with a
 * change request that a SECOND admin must approve (see ChangeRequestService).
 */
@RestController
@RequestMapping("/api/v1/policies")
@Tag(name = "Policies (admin)")
@SecurityRequirement(name = "bearerAuth")
public class PolicyController {

    private final PolicyService policies;
    private final ChangeRequestService changes;
    private final PolicySandbox sandbox;

    public PolicyController(PolicyService policies, ChangeRequestService changes, PolicySandbox sandbox) {
        this.policies = policies;
        this.changes = changes;
        this.sandbox = sandbox;
    }

    // ---- reads --------------------------------------------------------------------------------------

    @GetMapping
    @Operation(summary = "List active policies")
    public List<PolicyResponse> list() {
        return policies.list().stream().map(PolicyResponse::from).toList();
    }

    @GetMapping("/{id}")
    @Operation(summary = "Get the active version of a policy")
    public PolicyResponse get(@PathVariable UUID id) {
        return PolicyResponse.from(policies.get(id));
    }

    @GetMapping("/{id}/versions")
    @Operation(summary = "Version history (newest first)")
    public List<VersionSummary> versions(@PathVariable UUID id) {
        return policies.versions(id).stream().map(VersionSummary::from).toList();
    }

    @GetMapping("/{id}/versions/{version}")
    @Operation(summary = "One historical version, including its Rego")
    public VersionDetail version(@PathVariable UUID id, @PathVariable int version) {
        return VersionDetail.from(policies.version(id, version));
    }

    @GetMapping("/{id}/diff")
    @Operation(summary = "Line diff between two versions")
    public DiffResponse diff(@PathVariable UUID id, @RequestParam int from, @RequestParam int to) {
        PolicyVersion a = policies.version(id, from);
        PolicyVersion b = policies.version(id, to);
        LineDiff.Result d = LineDiff.diff(a.getRegoCode(), b.getRegoCode());
        return new DiffResponse("v" + from, "v" + to, d.lines(), d.additions(), d.deletions());
    }

    // ---- dry run ------------------------------------------------------------------------------------

    @PostMapping("/simulate")
    @Operation(summary = "Replay the last N audited decisions with the candidate Rego substituted for policy_id "
            + "(or added, if policy_id is omitted) and report which would flip. Runs in a sandbox OPA; live decisions are unaffected.")
    public SimulationResponse simulate(@Valid @RequestBody SimulateRequest request) {
        return sandbox.simulate(request.policyId(), request.regoCode(), request.limit() == null ? 100 : request.limit());
    }

    // ---- writes (all become change requests) ----------------------------------------------------------

    @PostMapping
    @Operation(summary = "Propose a new policy (needs a second admin's approval)")
    public ResponseEntity<ChangeRequestResponse> create(@Valid @RequestBody PolicyRequest request, Authentication auth) {
        return accepted(changes.requestCreate(request, Caller.from(auth)));
    }

    @PutMapping("/{id}")
    @Operation(summary = "Propose an update (needs a second admin's approval)")
    public ResponseEntity<ChangeRequestResponse> update(@PathVariable UUID id, @Valid @RequestBody PolicyRequest request,
                                                        Authentication auth) {
        return accepted(changes.requestUpdate(id, request, Caller.from(auth)));
    }

    @DeleteMapping("/{id}")
    @Operation(summary = "Propose deleting a policy (needs a second admin's approval)")
    public ResponseEntity<ChangeRequestResponse> delete(@PathVariable UUID id, Authentication auth) {
        return accepted(changes.requestDelete(id, Caller.from(auth)));
    }

    @PostMapping("/{id}/rollback")
    @Operation(summary = "Propose restoring an earlier version's content as a new version (needs approval)")
    public ResponseEntity<ChangeRequestResponse> rollback(@PathVariable UUID id, @Valid @RequestBody RollbackRequest request,
                                                          Authentication auth) {
        return accepted(changes.requestRollback(id, request.targetVersion(), Caller.from(auth)));
    }

    private static ResponseEntity<ChangeRequestResponse> accepted(com.example.pac.policy.ChangeRequest cr) {
        return ResponseEntity.status(HttpStatus.ACCEPTED)
                .location(URI.create("/api/v1/change-requests/" + cr.getId()))
                .body(ChangeRequestResponse.from(cr));
    }
}
