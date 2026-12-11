package com.example.pac.security;

import com.example.pac.config.AuthProperties;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.net.MalformedURLException;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

/**
 * Builds the access-token decoder. Deliberately hand-assembled (instead of the one-liner
 * {@code withJwkSetUri}) so that three security-relevant things are explicit and testable:
 * <ol>
 *   <li><b>Algorithm pinning</b>: only RS256 is accepted. HS256 ("alg confusion") and {@code alg=none}
 *       tokens are rejected because the key selector has no key for them.</li>
 *   <li><b>Key rotation</b>: keys are cached for {@code jwksCacheTtl}; a token with an unknown
 *       {@code kid} triggers one rate-limited re-fetch, so a newly rotated-in key is picked up
 *       without a restart, and a retired key stops working once the cache expires.</li>
 *   <li><b>Claim checks</b>: signature, {@code exp}/{@code nbf} (with small skew), exact issuer,
 *       and this API's audience.</li>
 * </ol>
 */
public final class TokenValidation {

    private TokenValidation() {}

    public static NimbusJwtDecoder decoder(AuthProperties props) {
        JWKSource<SecurityContext> keys;
        try {
            keys = JWKSourceBuilder.create(
                            java.net.URI.create(props.jwkSetUri()).toURL(),
                            new DefaultResourceRetriever(2000, 2000, 256 * 1024))
                    .cache(props.jwksCacheTtl().toMillis(), props.jwksRefreshTimeout().toMillis())
                    .refreshAheadCache(false)   // keep expiry deterministic: key set is re-fetched only when stale or kid unknown
                    .rateLimited(props.jwksMinInterval().toMillis())
                    .retrying(true)
                    .build();
        } catch (MalformedURLException e) {
            throw new IllegalStateException("Invalid app.auth.jwk-set-uri: " + props.jwkSetUri(), e);
        }

        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, keys));
        processor.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(JOSEObjectType.JWT));

        NimbusJwtDecoder decoder = new NimbusJwtDecoder(processor);
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                new JwtTimestampValidator(props.clockSkew()),
                new JwtIssuerValidator(props.issuer()),
                audience(props.audience())));
        return decoder;
    }

    static OAuth2TokenValidator<Jwt> audience(String required) {
        OAuth2Error error = new OAuth2Error("invalid_token", "The required audience is missing", null);
        return jwt -> jwt.getAudience() != null && jwt.getAudience().contains(required)
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(error);
    }
}
