package com.example.pac.web;

import com.example.pac.audit.AuditVerifier;
import com.example.pac.dto.Dtos.AuditHeadResponse;
import com.example.pac.dto.Dtos.AuditLogResponse;
import com.example.pac.dto.Dtos.AuditVerifyResponse;
import com.example.pac.dto.Dtos.PageResponse;
import com.example.pac.service.AuditService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Size;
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
    private final AuditVerifier verifier;

    public AuditController(AuditService service, AuditVerifier verifier) {
        this.service = service;
        this.verifier = verifier;
    }

    @GetMapping("/verify")
    @Operation(summary = "Recompute the whole hash chain. Optionally pass a previously recorded checkpoint "
            + "(expected_seq + expected_hash from /audit/head) to also detect tail truncation and history rewrites.")
    public AuditVerifyResponse verify(
            @RequestParam(name = "expected_seq", required = false) @Min(1) Long expectedSeq,
            @RequestParam(name = "expected_hash", required = false) @Size(min = 64, max = 64) String expectedHash) {
        if ((expectedSeq == null) != (expectedHash == null)) {
            throw new com.example.pac.exception.Exceptions.BadRequestException(
                    "expected_seq and expected_hash must be given together");
        }
        AuditVerifier.Result r = verifier.verify(expectedSeq, expectedHash);
        return new AuditVerifyResponse(r.valid(), r.entriesChecked(), r.legacyEntries(), r.headSeq(), r.headHash(),
                r.failedSeq(), r.reason());
    }

    @GetMapping("/head")
    @Operation(summary = "Current chain head (seq + hash). Store it somewhere the database admin cannot write; "
            + "pass it back to /audit/verify later as a checkpoint.")
    public AuditHeadResponse head() {
        AuditVerifier.Head h = verifier.head();
        return new AuditHeadResponse(h.seq(), h.hash());
    }

    @GetMapping
    @Operation(summary = "Paginated authorization decisions, newest first")
    public PageResponse<AuditLogResponse> list(
            @RequestParam(defaultValue = "100") @Min(1) @Max(500) int limit,
            @RequestParam(defaultValue = "0") @Min(0) int offset) {
        return service.list(limit, offset);
    }
}
