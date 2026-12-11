package com.example.pac.web;

import com.example.pac.policy.ChangeRequestService;
import com.example.pac.policy.ChangeStatus;
import com.example.pac.policy.PolicyDtos.ChangeRequestResponse;
import com.example.pac.policy.PolicyDtos.DecisionRequest;
import com.example.pac.policy.PolicyDtos.DiffResponse;
import com.example.pac.security.Caller;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** The approval queue for the two-person rule. Admin-only (SecurityConfig). */
@RestController
@RequestMapping("/api/v1/change-requests")
@Tag(name = "Change requests (admin)")
@SecurityRequirement(name = "bearerAuth")
public class ChangeRequestController {

    private final ChangeRequestService service;

    public ChangeRequestController(ChangeRequestService service) {
        this.service = service;
    }

    @GetMapping
    @Operation(summary = "List change requests (optionally only PENDING / APPROVED / REJECTED / CANCELLED), newest first")
    public List<ChangeRequestResponse> list(@RequestParam(required = false) ChangeStatus status) {
        return service.list(status).stream().map(ChangeRequestResponse::from).toList();
    }

    @GetMapping("/{id}")
    public ChangeRequestResponse get(@PathVariable UUID id) {
        return ChangeRequestResponse.from(service.get(id));
    }

    @GetMapping("/{id}/diff")
    @Operation(summary = "Current policy text vs the proposed text")
    public DiffResponse diff(@PathVariable UUID id) {
        return service.diff(id);
    }

    @PostMapping("/{id}/approve")
    @Operation(summary = "Approve and apply. Fails with 403 if you filed the request, 409 if the policy changed since.")
    public ChangeRequestResponse approve(@PathVariable UUID id, @Valid @RequestBody(required = false) DecisionRequest body,
                                         Authentication auth) {
        return ChangeRequestResponse.from(service.approve(id, comment(body), Caller.from(auth)));
    }

    @PostMapping("/{id}/reject")
    public ChangeRequestResponse reject(@PathVariable UUID id, @Valid @RequestBody(required = false) DecisionRequest body,
                                        Authentication auth) {
        return ChangeRequestResponse.from(service.reject(id, comment(body), Caller.from(auth)));
    }

    @PostMapping("/{id}/cancel")
    @Operation(summary = "Withdraw your own pending request")
    public ChangeRequestResponse cancel(@PathVariable UUID id, @Valid @RequestBody(required = false) DecisionRequest body,
                                        Authentication auth) {
        return ChangeRequestResponse.from(service.cancel(id, comment(body), Caller.from(auth)));
    }

    private static String comment(DecisionRequest body) {
        return body == null ? null : body.comment();
    }
}
