package com.example.pac.config;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * @param hmacKey secret for the audit hash chain. Must NOT be stored in the database: whoever has
 *                only DB access then cannot recompute a forged chain. Required, no default.
 */
@Validated
@ConfigurationProperties(prefix = "app.audit")
public record AuditProperties(
        @NotBlank @Size(min = 32, message = "app.audit.hmac-key must be at least 32 characters") String hmacKey) {}
