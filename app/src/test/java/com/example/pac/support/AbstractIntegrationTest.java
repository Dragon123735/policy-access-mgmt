package com.example.pac.support;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.client.WireMock;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/** Real Spring context + real PostgreSQL (Testcontainers) + WireMock standing in for OPA. */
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
    }

    @BeforeEach
    void resetOpaStubs() {
        Infra.OPA.resetAll();
        // Happy-path defaults; individual tests override as needed.
        Infra.OPA.stubFor(WireMock.put(WireMock.urlPathMatching("/v1/policies/.*")).willReturn(WireMock.ok()));
        Infra.OPA.stubFor(WireMock.delete(WireMock.urlPathMatching("/v1/policies/.*")).willReturn(WireMock.ok()));
        Infra.OPA.stubFor(WireMock.post(WireMock.urlPathEqualTo("/v1/data/authz"))
                .willReturn(WireMock.okJson("{\"result\":{\"allow\":true,\"reasons\":[\"role USER permits read\"]}}")));
    }

    protected String login(String username, String password) throws Exception {
        String body = json.writeValueAsString(Map.of("username", username, "password", password));
        String response = mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        JsonNode node = json.readTree(response);
        return "Bearer " + node.get("token").asText();
    }

    protected String adminToken() throws Exception { return login("admin", "admin"); }

    protected String userToken() throws Exception { return login("user", "user"); }
}
