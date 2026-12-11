package com.example.pac.security;

import com.example.pac.config.JwtProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import javax.crypto.SecretKey;
import org.springframework.stereotype.Service;

/** Issues and validates HMAC-signed JWTs carrying the user's roles. */
@Service
public class JwtService {

    private static final String ROLES_CLAIM = "roles";

    private final JwtProperties props;
    private final SecretKey key;

    public JwtService(JwtProperties props) {
        this.props = props;
        this.key = Keys.hmacShaKeyFor(props.secret().getBytes(StandardCharsets.UTF_8));
    }

    public String issue(String username, Set<String> roles) {
        Instant now = Instant.now();
        return Jwts.builder()
                .issuer(props.issuer())
                .subject(username)
                .claim(ROLES_CLAIM, List.copyOf(roles))
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(props.ttl())))
                .signWith(key)
                .compact();
    }

    /**
     * Validates signature, expiry and issuer. Returns empty for ANY failure so callers cannot
     * distinguish (or leak) why a token was rejected.
     */
    public Optional<AuthenticatedUser> parse(String token) {
        try {
            Claims claims = Jwts.parser()
                    .verifyWith(key)
                    .requireIssuer(props.issuer())
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
            Object raw = claims.get(ROLES_CLAIM);
            Set<String> roles = raw instanceof List<?> list
                    ? Set.copyOf(list.stream().map(String::valueOf).toList())
                    : Set.of();
            return Optional.of(new AuthenticatedUser(claims.getSubject(), roles));
        } catch (JwtException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    public long ttlSeconds() {
        return props.ttl().toSeconds();
    }

    public record AuthenticatedUser(String username, Set<String> roles) {}
}
