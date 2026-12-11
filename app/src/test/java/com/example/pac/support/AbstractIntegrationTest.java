package com.example.pac.support;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.client.WireMock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Real Spring context + real PostgreSQL (Testcontainers). WireMock plays two roles: the OPA server
 * and the identity provider's JWKS endpoint, so tokens go through the real validation path.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@ExtendWith(DockerAvailableCondition.class)
public abstract class AbstractIntegrationTest {

    @Autowired protected MockMvc mvc;
    @Autowired protected ObjectMapper json;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", Infra.POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", Infra.POSTGRES::getUsername);
        registry.add("spring.datasource.password", Infra.POSTGRES::getPassword);
        registry.add("app.opa.url", Infra.OPA::baseUrl);
        registry.add("app.opa.sandbox-url", Infra.OPA::baseUrl);
        registry.add("app.auth.jwk-set-uri", () -> Infra.OPA.baseUrl() + "/jwks");
    }

    @BeforeEach
    void resetStubs() {
        Infra.OPA.resetAll();
        // Happy-path defaults; individual tests override as needed.
        Infra.OPA.stubFor(WireMock.get(WireMock.urlPathEqualTo("/jwks"))
                .willReturn(WireMock.okJson(TestTokens.jwks(TestTokens.KEY))));
        Infra.OPA.stubFor(WireMock.get(WireMock.urlPathEqualTo("/v1/policies")).willReturn(WireMock.okJson("{\"result\":[]}")));
        Infra.OPA.stubFor(WireMock.put(WireMock.urlPathMatching("/v1/policies/.*")).willReturn(WireMock.ok()));
        Infra.OPA.stubFor(WireMock.delete(WireMock.urlPathMatching("/v1/policies/.*")).willReturn(WireMock.ok()));
        Infra.OPA.stubFor(WireMock.post(WireMock.urlPathEqualTo("/v1/data/authz"))
                .willReturn(WireMock.okJson("{\"result\":{\"allow\":true,\"reasons\":[\"role USER permits read\"]}}")));
    }

    protected String adminToken() { return TestTokens.admin(); }

    protected String admin2Token() { return TestTokens.bearer("admin2", "ADMIN", "USER"); }

    protected String userToken() { return TestTokens.user(); }
}
