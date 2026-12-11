package com.example.pac.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.example.pac.config.AuthProperties;
import com.example.pac.support.TestTokens;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.nimbusds.jose.jwk.RSAKey;
import java.time.Duration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

/**
 * Exercises the real decoder against a fake JWKS endpoint, including signing-key ROTATION:
 * the realistic sequence is  [A] -> [A,B] (B introduced) -> [B] (A retired).
 */
class TokenValidationTest {

    private WireMockServer idp;
    private final RSAKey keyA = TestTokens.newKey("key-A");
    private final RSAKey keyB = TestTokens.newKey("key-B");

    @BeforeEach
    void start() {
        idp = new WireMockServer(WireMockConfiguration.options().dynamicPort());
        idp.start();
        publish(keyA);
    }

    @AfterEach
    void stop() { if (idp.isRunning()) idp.stop(); }

    private void publish(RSAKey... keys) {
        idp.resetMappings();
        idp.stubFor(WireMock.get("/jwks").willReturn(WireMock.okJson(TestTokens.jwks(keys))));
    }

    private NimbusJwtDecoder decoder(Duration cacheTtl, Duration minInterval) {
        return TokenValidation.decoder(new AuthProperties(
                TestTokens.ISSUER, idp.baseUrl() + "/jwks", TestTokens.AUDIENCE,
                cacheTtl, Duration.ofSeconds(2), minInterval, Duration.ofSeconds(5)));
    }

    private String token(RSAKey key) {
        return TestTokens.sign(key, TestTokens.claims("alice", "USER").build());
    }

    @Test
    void validTokenIsAccepted() {
        Jwt jwt = decoder(Duration.ofMinutes(5), Duration.ZERO).decode(token(keyA));
        assertThat(jwt.getClaimAsString("preferred_username")).isEqualTo("alice");
    }

    @Test
    void tokenSignedByAKeyThatIsNotPublishedIsRejected() {
        assertThatThrownBy(() -> decoder(Duration.ofMinutes(5), Duration.ZERO).decode(token(keyB)))
                .isInstanceOf(JwtException.class);
    }

    @Test
    void newlyRotatedInKeyIsPickedUpWithoutRestart() {
        NimbusJwtDecoder decoder = decoder(Duration.ofMinutes(5), Duration.ZERO);
        decoder.decode(token(keyA));                       // primes the cache with [A]

        publish(keyA, keyB);                               // IdP introduces B
        // Cache still says [A], but an unknown kid triggers a refresh, so B-signed tokens now work.
        assertThat(decoder.decode(token(keyB)).getSubject()).isNotBlank();
        // Tokens issued before the rotation (signed by A) keep working during the overlap window.
        assertThat(decoder.decode(token(keyA)).getSubject()).isNotBlank();
    }

    @Test
    void retiredKeyStopsWorkingOnceTheCacheExpires() throws Exception {
        NimbusJwtDecoder decoder = decoder(Duration.ofMillis(300), Duration.ZERO);
        String oldToken = token(keyA);
        decoder.decode(oldToken);

        publish(keyB);                                     // A retired
        Thread.sleep(500);                                 // let the cached JWKS expire
        assertThatThrownBy(() -> decoder.decode(oldToken)).isInstanceOf(JwtException.class);
        assertThat(decoder.decode(token(keyB)).getSubject()).isNotBlank();
    }

    @Test
    void unknownKidsCannotHammerTheIdp() {
        NimbusJwtDecoder decoder = decoder(Duration.ofMinutes(10), Duration.ofMinutes(5));
        decoder.decode(token(keyA));
        int before = idp.getAllServeEvents().size();

        for (int i = 0; i < 20; i++) {
            RSAKey stranger = TestTokens.newKey("stranger-" + i);
            assertThatThrownBy(() -> decoder.decode(token(stranger))).isInstanceOf(JwtException.class);
        }
        // Rate limiting keeps JWKS fetches to (at most) one extra despite 20 unknown-kid tokens.
        assertThat(idp.getAllServeEvents().size() - before).isLessThanOrEqualTo(1);
    }

    @Test
    void onlyRs256IsAccepted() {
        NimbusJwtDecoder decoder = decoder(Duration.ofMinutes(5), Duration.ZERO);
        var claims = TestTokens.claims("alice", "USER").build();
        assertThatThrownBy(() -> decoder.decode(TestTokens.hs256Forgery(claims))).isInstanceOf(JwtException.class);
        assertThatThrownBy(() -> decoder.decode(TestTokens.unsigned(claims))).isInstanceOf(JwtException.class);
    }

    @Test
    void idpOutageWithEmptyCacheFailsClosed() {
        NimbusJwtDecoder decoder = decoder(Duration.ofMinutes(5), Duration.ZERO);
        idp.stop();   // nothing cached yet, IdP unreachable: validation must fail, never "allow"
        assertThatThrownBy(() -> decoder.decode(token(keyA))).isInstanceOf(JwtException.class);
    }
}
