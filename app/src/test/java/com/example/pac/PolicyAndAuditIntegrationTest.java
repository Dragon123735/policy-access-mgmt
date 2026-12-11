package com.example.pac;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.deleteRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.putRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.pac.support.AbstractIntegrationTest;
import com.example.pac.support.Infra;
import com.fasterxml.jackson.databind.JsonNode;
import com.github.tomakehurst.wiremock.client.WireMock;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;

/** End-to-end flows: DB + service + controllers + (stubbed) OPA. */
class PolicyAndAuditIntegrationTest extends AbstractIntegrationTest {

    private static final String REGO = "package authz\nimport rego.v1\nallow if true";

    private String policyJson(String name, String rego) throws Exception {
        return json.writeValueAsString(Map.of("name", name, "description", "test", "rego_code", rego));
    }

    private JsonNode createPolicy(String admin, String name) throws Exception {
        String body = mvc.perform(post("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, admin)
                        .contentType(MediaType.APPLICATION_JSON).content(policyJson(name, REGO)))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return json.readTree(body);
    }

    @Test
    void createPushesRegoToOpaAndIsReadableBack() throws Exception {
        String admin = adminToken();
        JsonNode created = createPolicy(admin, "create-" + UUID.randomUUID());
        String id = created.get("id").asText();

        assertThat(created.get("version").asInt()).isEqualTo(1);
        Infra.OPA.verify(putRequestedFor(urlPathEqualTo("/v1/policies/" + id))
                .withRequestBody(equalTo(REGO)));

        mvc.perform(get("/api/v1/policies/" + id).header(HttpHeaders.AUTHORIZATION, admin))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.rego_code").value(REGO));
    }

    @Test
    void invalidRegoIsRejectedWith400AndNothingIsPersisted() throws Exception {
        Infra.OPA.stubFor(WireMock.put(WireMock.urlPathMatching("/v1/policies/.*"))
                .willReturn(aResponse().withStatus(400).withHeader("Content-Type", "application/json")
                        .withBody("{\"code\":\"invalid_parameter\",\"message\":\"rego_parse_error: unexpected token\"}")));
        String admin = adminToken();
        String name = "broken-" + UUID.randomUUID();

        mvc.perform(post("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, admin)
                        .contentType(MediaType.APPLICATION_JSON).content(policyJson(name, "not rego")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.details[0]").value("rego_parse_error: unexpected token"));

        // Transaction rolled back: the policy must not exist in PostgreSQL.
        String list = mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, admin))
                .andReturn().getResponse().getContentAsString();
        assertThat(list).doesNotContain(name);
    }

    @Test
    void opaOutageOnCreateReturns503AndRollsBack() throws Exception {
        Infra.OPA.stubFor(WireMock.put(WireMock.urlPathMatching("/v1/policies/.*"))
                .willReturn(aResponse().withStatus(500)));
        String admin = adminToken();
        String name = "outage-" + UUID.randomUUID();

        mvc.perform(post("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, admin)
                        .contentType(MediaType.APPLICATION_JSON).content(policyJson(name, REGO)))
                .andExpect(status().isServiceUnavailable());

        String list = mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, admin))
                .andReturn().getResponse().getContentAsString();
        assertThat(list).doesNotContain(name);
    }

    @Test
    void duplicateNameReturns409() throws Exception {
        String admin = adminToken();
        String name = "dup-" + UUID.randomUUID();
        createPolicy(admin, name);

        mvc.perform(post("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, admin)
                        .contentType(MediaType.APPLICATION_JSON).content(policyJson(name, REGO)))
                .andExpect(status().isConflict());
    }

    @Test
    void updateBumpsVersionAndRepushesToOpa() throws Exception {
        String admin = adminToken();
        String id = createPolicy(admin, "upd-" + UUID.randomUUID()).get("id").asText();
        String newRego = "package authz\nimport rego.v1\nallow if false";

        mvc.perform(put("/api/v1/policies/" + id).header(HttpHeaders.AUTHORIZATION, admin)
                        .contentType(MediaType.APPLICATION_JSON).content(policyJson("renamed-" + id, newRego)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.version").value(2))
                .andExpect(jsonPath("$.rego_code").value(newRego));

        Infra.OPA.verify(putRequestedFor(urlPathEqualTo("/v1/policies/" + id)).withRequestBody(equalTo(newRego)));
    }

    @Test
    void deleteRemovesPolicyFromDatabaseAndOpa() throws Exception {
        String admin = adminToken();
        String id = createPolicy(admin, "del-" + UUID.randomUUID()).get("id").asText();

        mvc.perform(delete("/api/v1/policies/" + id).header(HttpHeaders.AUTHORIZATION, admin))
                .andExpect(status().isNoContent());

        Infra.OPA.verify(deleteRequestedFor(urlPathEqualTo("/v1/policies/" + id)));
        mvc.perform(get("/api/v1/policies/" + id).header(HttpHeaders.AUTHORIZATION, admin))
                .andExpect(status().isNotFound());
    }

    @Test
    void getUnknownPolicyReturns404() throws Exception {
        mvc.perform(get("/api/v1/policies/" + UUID.randomUUID()).header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isNotFound());
    }

    @Test
    void policyValidationRejectsBlankFields() throws Exception {
        mvc.perform(post("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"\",\"rego_code\":\"\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.details").isNotEmpty());
    }

    // ---- authorize + audit ----------------------------------------------------------------------

    @Test
    void everyDecisionIsAuditedAndVisibleToAdmins() throws Exception {
        Infra.OPA.stubFor(WireMock.post(urlPathEqualTo("/v1/data/authz"))
                .willReturn(aResponse().withHeader("Content-Type", "application/json")
                        .withBody("{\"result\":{\"allow\":false}}")));

        String subjectId = "audit-" + UUID.randomUUID();
        String body = json.writeValueAsString(Map.of(
                "subject", Map.of("id", subjectId, "roles", java.util.List.of("GUEST")),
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
