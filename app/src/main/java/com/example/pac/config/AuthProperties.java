package com.example.pac.config;

import jakarta.validation.constraints.NotBlank;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/**
 * OIDC resource-server settings. The app never issues tokens; it only validates RS256 access
 * tokens minted by the identity provider (Keycloak).
 *
 * @param issuer             exact {@code iss} the tokens must carry (the IdP's PUBLIC URL)
 * @param jwkSetUri          where to fetch signing keys; may be an internal URL different from the issuer
 * @param audience           required {@code aud} value (this API)
 * @param jwksCacheTtl       how long fetched keys are trusted before re-fetching
 * @param jwksRefreshTimeout max time a request waits for a key refresh
 * @param jwksMinInterval    minimum gap between JWKS fetches (stops unknown-kid tokens from hammering the IdP)
 * @param clockSkew          tolerated clock difference for exp/nbf
 */
@Validated
@ConfigurationProperties(prefix = "app.auth")
public record AuthProperties(
        @NotBlank String issuer,
        @NotBlank String jwkSetUri,
        @DefaultValue("pac-api") String audience,
        @DefaultValue("5m") Duration jwksCacheTtl,
        @DefaultValue("15s") Duration jwksRefreshTimeout,
        @DefaultValue("30s") Duration jwksMinInterval,
        @DefaultValue("30s") Duration clockSkew) {}
