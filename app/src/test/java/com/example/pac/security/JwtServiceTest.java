package com.example.pac.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.example.pac.config.JwtProperties;
import com.example.pac.security.JwtService.AuthenticatedUser;
import java.time.Duration;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

class JwtServiceTest {

    private static final String SECRET = "unit-test-secret-unit-test-secret-0123456789";

    private static JwtService service(String secret, Duration ttl, String issuer) {
        return new JwtService(new JwtProperties(secret, ttl, issuer));
    }

    @Test
    void roundTripPreservesSubjectAndRoles() {
        JwtService jwt = service(SECRET, Duration.ofMinutes(5), "pac");
        String token = jwt.issue("alice", Set.of("ADMIN", "USER"));

        Optional<AuthenticatedUser> user = jwt.parse(token);

        assertThat(user).isPresent();
        assertThat(user.get().username()).isEqualTo("alice");
        assertThat(user.get().roles()).containsExactlyInAnyOrder("ADMIN", "USER");
    }

    @Test
    void expiredTokenIsRejected() {
        JwtService jwt = service(SECRET, Duration.ofMinutes(-1), "pac");
        assertThat(jwt.parse(jwt.issue("alice", Set.of("USER")))).isEmpty();
    }

    @Test
    void tokenSignedWithDifferentSecretIsRejected() {
        String forged = service("another-secret-another-secret-0123456789xx", Duration.ofMinutes(5), "pac")
                .issue("mallory", Set.of("ADMIN"));
        assertThat(service(SECRET, Duration.ofMinutes(5), "pac").parse(forged)).isEmpty();
    }

    @Test
    void tokenFromDifferentIssuerIsRejected() {
        String token = service(SECRET, Duration.ofMinutes(5), "someone-else").issue("alice", Set.of("USER"));
        assertThat(service(SECRET, Duration.ofMinutes(5), "pac").parse(token)).isEmpty();
    }

    @Test
    void tamperedPayloadIsRejected() {
        JwtService jwt = service(SECRET, Duration.ofMinutes(5), "pac");
        String[] parts = jwt.issue("alice", Set.of("USER")).split("\\.");
        // Swap in the payload of a different (admin) token but keep the original signature.
        String adminPayload = jwt.issue("alice", Set.of("ADMIN")).split("\\.")[1];
        assertThat(jwt.parse(parts[0] + "." + adminPayload + "." + parts[2])).isEmpty();
    }

    @Test
    void garbageIsRejectedWithoutThrowing() {
        JwtService jwt = service(SECRET, Duration.ofMinutes(5), "pac");
        assertThat(jwt.parse("not-a-jwt")).isEmpty();
        assertThat(jwt.parse("")).isEmpty();
        assertThat(jwt.parse("a.b.c")).isEmpty();
    }
}
