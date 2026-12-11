package com.example.pac.web;

import com.example.pac.dto.Dtos.AuditLogResponse;
import com.example.pac.dto.Dtos.PageResponse;
import com.example.pac.service.AuditService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Admin-only (enforced in SecurityConfig: role ADMIN). */
@RestController
@RequestMapping("/api/v1/audit")
@Tag(name = "Audit (admin)")
@SecurityRequirement(name = "bearerAuth")
public class AuditController {

    private final AuditService service;

    public AuditController(AuditService service) {
        this.service = service;
    }

    @GetMapping
    @Operation(summary = "Paginated authorization decisions, newest first")
    public PageResponse<AuditLogResponse> list(
            @RequestParam(defaultValue = "100") @Min(1) @Max(500) int limit,
            @RequestParam(defaultValue = "0") @Min(0) int offset) {
        return service.list(limit, offset);
    }
}
