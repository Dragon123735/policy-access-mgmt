package com.example.pac.security;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

/**
 * The verified identity behind a request, extracted from the validated access token.
 * Everything here comes from signed claims, never from the request body.
 */
public record Caller(String username, String subject, Set<String> roles, String department) {

    public static final String ADMIN = "ADMIN";
    public static final String AUTHZ_SERVICE = "AUTHZ_SERVICE";

    public static Caller from(Authentication authentication) {
        if (!(authentication instanceof JwtAuthenticationToken token)) {
            throw new IllegalStateException("Expected a JWT-authenticated request");
        }
        Jwt jwt = token.getToken();
        Set<String> roles = new TreeSet<>();
        token.getAuthorities().forEach(a -> roles.add(a.getAuthority().replaceFirst("^ROLE_", "")));
        String username = jwt.getClaimAsString("preferred_username");
        return new Caller(username != null ? username : jwt.getSubject(), jwt.getSubject(), roles,
                jwt.getClaimAsString("department"));
    }

    /** ADMIN users and service accounts may ask about arbitrary subjects. */
    public boolean mayQueryAnySubject() {
        return roles.contains(ADMIN) || roles.contains(AUTHZ_SERVICE);
    }

    /** A subject id in a request "is me" if it names this caller's username or token subject. */
    public boolean isSelf(Object subjectId) {
        if (subjectId == null) {
            return false;
        }
        String id = String.valueOf(subjectId);
        return id.equals(username) || id.equals(subject);
    }

    /** The subject document handed to OPA for a self-query, built purely from verified claims. */
    public Map<String, Object> asSubject() {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("id", username);
        List<String> sorted = new ArrayList<>(roles);
        s.put("roles", sorted);
        if (department != null) {
            s.put("department", department);
        }
        return s;
    }
}
