package com.example.pac.config;

import com.example.pac.security.KeycloakRoleConverter;
import com.example.pac.security.RateLimitFilter;
import com.example.pac.security.TokenValidation;
import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    JwtDecoder jwtDecoder(AuthProperties props) {
        return TokenValidation.decoder(props);
    }

    @Bean
    JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(new KeycloakRoleConverter());
        converter.setPrincipalClaimName("preferred_username");
        return converter;
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, JwtDecoder decoder,
                                            JwtAuthenticationConverter converter,
                                            RateLimitProperties rateLimit) throws Exception {
        http
            // Stateless bearer-token API: no cookies/sessions, hence no CSRF surface.
            .csrf(csrf -> csrf.disable())
            .cors(Customizer.withDefaults())
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/v3/api-docs/**", "/swagger-ui.html", "/swagger-ui/**").permitAll()
                .requestMatchers("/actuator/health/**", "/error").permitAll()
                // ReBAC queries: any authenticated caller, but RebacService restricts non-privileged callers to themselves.
                .requestMatchers(HttpMethod.POST, "/api/v1/rebac/check", "/api/v1/rebac/list-objects").authenticated()
                // Admin-only management endpoints (realm role ADMIN).
                .requestMatchers("/api/v1/policies/**", "/api/v1/change-requests/**", "/api/v1/audit/**",
                        "/api/v1/rebac/**").hasRole("ADMIN")
                // Everything else (e.g. /authorize) needs any valid token; finer rules live in the services.
                .anyRequest().authenticated())
            // Missing/invalid token -> 401 + WWW-Authenticate; valid token without role -> 403.
            .oauth2ResourceServer(o -> o.jwt(j -> j.decoder(decoder).jwtAuthenticationConverter(converter)))
            // Rate limit after authentication so buckets are keyed per user.
            .addFilterAfter(new RateLimitFilter(rateLimit), BearerTokenAuthenticationFilter.class);
        return http.build();
    }

    @Bean
    CorsConfigurationSource corsConfigurationSource(CorsProperties props) {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOrigins(props.allowedOrigins());   // explicit list, never "*"
        cfg.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        cfg.setAllowedHeaders(List.of("Authorization", "Content-Type"));
        cfg.setAllowCredentials(false);                  // bearer tokens, not cookies
        cfg.setMaxAge(3600L);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", cfg);
        return source;
    }
}
