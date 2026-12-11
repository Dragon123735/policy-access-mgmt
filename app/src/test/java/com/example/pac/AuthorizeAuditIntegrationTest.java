package com.example.pac;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.pac.support.AbstractIntegrationTest;
import com.example.pac.support.Infra;
import com.fasterxml.jackson.databind.JsonNode;
import com.github.tomakehurst.wiremock.client.WireMock;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;

/** /authorize end to end (DB + service + controllers + stubbed OPA) and the audit trail it produces. */
class AuthorizeAuditIntegrationTest extends AbstractIntegrationTest {

    @Test
    void everyDecisionIsAuditedAndVisibleToAdmins() throws Exception {
        Infra.OPA.stubFor(WireMock.post(urlPathEqualTo("/v1/data/authz"))
                .willReturn(aResponse().withHeader("Content-Type", "application/json").withBody("{\"result\":{\"allow\":false}}")));

        String subjectId = "audit-" + UUID.randomUUID();
        String body = json.writeValueAsString(Map.of(
                "subject", Map.of("id", subjectId, "roles", List.of("GUEST")),
                "resource", Map.of("type", "doc"),
                "action", "delete"));

        String response = mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(false))
                .andExpect(jsonPath("$.reason").value("no policy rule granted access (default deny)"))
                .andReturn().getResponse().getContentAsString();
        String decisionId = json.readTree(response).get("decision_id").asText();

        String audit = mvc.perform(get("/api/v1/audit?limit=50").header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.limit").value(50))
                .andReturn().getResponse().getContentAsString();
        JsonNode first = json.readTree(audit).get("items").get(0); // newest first
        assertThat(first.get("decision_id").asText()).isEqualTo(decisionId);
        assertThat(first.get("subject").get("id").asText()).isEqualTo(subjectId);
        assertThat(first.get("action").asText()).isEqualTo("delete");
        assertThat(first.get("allowed").asBoolean()).isFalse();
        assertThat(first.get("kind").asText()).isEqualTo("POLICY");
        assertThat(first.get("hash").asText()).hasSize(64);
    }

    @Test
    void authorizeFailsClosedWith503WhenOpaIsDown() throws Exception {
        Infra.OPA.stubFor(WireMock.post(urlPathEqualTo("/v1/data/authz")).willReturn(aResponse().withStatus(500)));

        mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, userToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subject\":{\"id\":\"user\"},\"resource\":{},\"action\":\"read\"}"))
                .andExpect(status().isServiceUnavailable());
    }

    @Test
    void opaInputContainsSubjectResourceActionAndContext() throws Exception {
        mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subject\":{\"department\":\"eng\"},\"resource\":{\"department\":\"eng\"},"
                                + "\"action\":\"read\",\"context\":{\"ip\":\"10.0.0.1\"}}"))
                .andExpect(status().isOk());

        Infra.OPA.verify(WireMock.postRequestedFor(urlPathEqualTo("/v1/data/authz"))
                .withRequestBody(WireMock.matchingJsonPath("$.input.subject.department", equalTo("eng")))
                .withRequestBody(WireMock.matchingJsonPath("$.input.context.ip", equalTo("10.0.0.1")))
                .withRequestBody(WireMock.matchingJsonPath("$.input.action", equalTo("read"))));
    }
}
