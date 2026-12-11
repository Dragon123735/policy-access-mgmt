package com.example.pac.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.example.pac.support.TestTokens;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;

class CallerTest {

    private static JwtAuthenticationConverter converter() {
        JwtAuthenticationConverter c = new JwtAuthenticationConverter();
        c.setJwtGrantedAuthoritiesConverter(new KeycloakRoleConverter());
        c.setPrincipalClaimName("preferred_username");
        return c;
    }

    private static Caller callerFor(String username, String... roles) throws Exception {
        var claims = TestTokens.claims(username, roles).build();
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "RS256")
                .claims(m -> m.putAll(claims.getClaims()))
                .issuedAt(claims.getIssueTime().toInstant()).expiresAt(claims.getExpirationTime().toInstant()).build();
        return Caller.from(converter().convert(jwt));
    }

    @Test
    void rolesComeFromTheRealmAccessClaim() throws Exception {
        Caller caller = callerFor("alice", "USER", "ADMIN");
        assertThat(caller.roles()).containsExactlyInAnyOrder("USER", "ADMIN");
        assertThat(caller.username()).isEqualTo("alice");
        assertThat(caller.mayQueryAnySubject()).isTrue();
    }

    @Test
    void plainUserMayOnlyQuerySelf() throws Exception {
        Caller caller = callerFor("alice", "USER");
        assertThat(caller.mayQueryAnySubject()).isFalse();
        assertThat(caller.isSelf("alice")).isTrue();
        assertThat(caller.isSelf(caller.subject())).isTrue();
        assertThat(caller.isSelf("bob")).isFalse();
        assertThat(caller.isSelf(null)).isFalse();
    }

    @Test
    void serviceRoleMayQueryAnySubject() throws Exception {
        assertThat(callerFor("svc", "AUTHZ_SERVICE").mayQueryAnySubject()).isTrue();
    }

    @Test
    void subjectDocumentIsBuiltFromClaimsOnly() throws Exception {
        Map<String, Object> subject = callerFor("alice", "USER").asSubject();
        assertThat(subject).containsEntry("id", "alice").containsEntry("roles", List.of("USER"))
                .containsEntry("department", "engineering");
    }

    @Test
    void roleConverterIgnoresMissingOrMalformedClaims() {
        Jwt noRoles = Jwt.withTokenValue("t").header("alg", "RS256").claim("sub", "x").build();
        Jwt malformed = Jwt.withTokenValue("t").header("alg", "RS256").claim("sub", "x")
                .claim("realm_access", "oops").build();
        assertThat(new KeycloakRoleConverter().convert(noRoles)).isEmpty();
        assertThat(new KeycloakRoleConverter().convert(malformed)).isEmpty();
        assertThat(new KeycloakRoleConverter().convert(
                Jwt.withTokenValue("t").header("alg", "RS256").claim("realm_access", Map.of("roles", List.of("A"))).build()))
                .containsExactly(new SimpleGrantedAuthority("ROLE_A"));
        assertThat(Set.of("A")).hasSize(1);
    }
}
