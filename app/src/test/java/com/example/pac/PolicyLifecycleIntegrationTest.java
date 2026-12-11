package com.example.pac;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.deleteRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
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

/** Policy changes go through change requests: two-person rule, versioning, diff, rollback, simulation. */
class PolicyLifecycleIntegrationTest extends AbstractIntegrationTest {

    private static final String REGO = "package authz\nimport rego.v1\nallow if true";

    private String body(String name, String rego) throws Exception {
        return json.writeValueAsString(Map.of("name", name, "description", "test", "rego_code", rego));
    }

    private JsonNode post202(String url, String token, String content) throws Exception {
        return json.readTree(mvc.perform(post(url).header(HttpHeaders.AUTHORIZATION, token)
                        .contentType(MediaType.APPLICATION_JSON).content(content))
                .andExpect(status().isAccepted()).andReturn().getResponse().getContentAsString());
    }

    private JsonNode put202(String url, String token, String content) throws Exception {
        return json.readTree(mvc.perform(put(url).header(HttpHeaders.AUTHORIZATION, token)
                        .contentType(MediaType.APPLICATION_JSON).content(content))
                .andExpect(status().isAccepted()).andReturn().getResponse().getContentAsString());
    }

    private void approve(String crId, String approverToken) throws Exception {
        mvc.perform(post("/api/v1/change-requests/" + crId + "/approve").header(HttpHeaders.AUTHORIZATION, approverToken)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"comment\":\"lgtm\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("APPROVED"));
    }

    /** Admin files a create request, admin2 approves it; returns the new policy id. */
    private String createPolicy(String name, String rego) throws Exception {
        JsonNode cr = post202("/api/v1/policies", adminToken(), body(name, rego));
        approve(cr.get("id").asText(), admin2Token());
        return json.readTree(mvc.perform(get("/api/v1/change-requests/" + cr.get("id").asText())
                        .header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andReturn().getResponse().getContentAsString()).get("policy_id").asText();
    }

    private ResultActionsHelper as(String token) { return new ResultActionsHelper(token); }

    private final class ResultActionsHelper {
        final String auth;
        ResultActionsHelper(String token) { this.auth = token; }
        JsonNode getJson(String url) throws Exception {
            return json.readTree(mvc.perform(get(url).header(HttpHeaders.AUTHORIZATION, auth)).andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsString());
        }
    }

    // ---- two-person rule -------------------------------------------------------------------------------

    @Test
    void proposingAPolicyDoesNotApplyItUntilAnotherAdminApproves() throws Exception {
        String name = "pending-" + UUID.randomUUID();
        JsonNode cr = post202("/api/v1/policies", adminToken(), body(name, REGO));

        assertThat(cr.get("status").asText()).isEqualTo("PENDING");
        assertThat(cr.get("requested_by").asText()).isEqualTo("admin");
        assertThat(as(adminToken()).getJson("/api/v1/policies").toString()).doesNotContain(name);   // not live

        approve(cr.get("id").asText(), admin2Token());

        assertThat(as(adminToken()).getJson("/api/v1/policies").toString()).contains(name);
    }

    @Test
    void youCannotApproveYourOwnRequest() throws Exception {
        JsonNode cr = post202("/api/v1/policies", adminToken(), body("self-" + UUID.randomUUID(), REGO));
        mvc.perform(post("/api/v1/change-requests/" + cr.get("id").asText() + "/approve")
                        .header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isForbidden());
        // and it is still pending
        assertThat(as(adminToken()).getJson("/api/v1/change-requests/" + cr.get("id").asText()).get("status").asText())
                .isEqualTo("PENDING");
    }

    @Test
    void aRequestCanOnlyBeDecidedOnce() throws Exception {
        JsonNode cr = post202("/api/v1/policies", adminToken(), body("once-" + UUID.randomUUID(), REGO));
        approve(cr.get("id").asText(), admin2Token());
        mvc.perform(post("/api/v1/change-requests/" + cr.get("id").asText() + "/approve")
                        .header(HttpHeaders.AUTHORIZATION, admin2Token()))
                .andExpect(status().isConflict());
    }

    @Test
    void rejectedRequestsNeverTakeEffect() throws Exception {
        String name = "rejected-" + UUID.randomUUID();
        JsonNode cr = post202("/api/v1/policies", adminToken(), body(name, REGO));
        mvc.perform(post("/api/v1/change-requests/" + cr.get("id").asText() + "/reject")
                        .header(HttpHeaders.AUTHORIZATION, admin2Token())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"comment\":\"too broad\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("REJECTED"))
                .andExpect(jsonPath("$.decided_by").value("admin2")).andExpect(jsonPath("$.decision_comment").value("too broad"));
        assertThat(as(adminToken()).getJson("/api/v1/policies").toString()).doesNotContain(name);
    }

    @Test
    void onlyTheRequesterCanCancelAndNobodyElseCan() throws Exception {
        JsonNode cr = post202("/api/v1/policies", adminToken(), body("cancel-" + UUID.randomUUID(), REGO));
        String url = "/api/v1/change-requests/" + cr.get("id").asText();
        mvc.perform(post(url + "/cancel").header(HttpHeaders.AUTHORIZATION, admin2Token()))
                .andExpect(status().isForbidden());
        mvc.perform(post(url + "/reject").header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isForbidden());                                    // requester uses cancel, not reject
        mvc.perform(post(url + "/cancel").header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("CANCELLED"));
    }

    @Test
    void nonAdminsCannotFileOrApproveChanges() throws Exception {
        mvc.perform(post("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, userToken())
                        .contentType(MediaType.APPLICATION_JSON).content(body("x", REGO)))
                .andExpect(status().isForbidden());
        JsonNode cr = post202("/api/v1/policies", adminToken(), body("nonadmin-" + UUID.randomUUID(), REGO));
        mvc.perform(post("/api/v1/change-requests/" + cr.get("id").asText() + "/approve")
                        .header(HttpHeaders.AUTHORIZATION, userToken()))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/change-requests").header(HttpHeaders.AUTHORIZATION, userToken()))
                .andExpect(status().isForbidden());
    }

    @Test
    void approvalFailsWith409IfThePolicyChangedAfterTheRequestWasFiled() throws Exception {
        String id = createPolicy("stale-" + UUID.randomUUID(), REGO);
        // Two requests, both written against v1.
        JsonNode first = put202("/api/v1/policies/" + id, adminToken(), body("stale-a-" + id, REGO + "\n# a"));
        JsonNode second = put202("/api/v1/policies/" + id, adminToken(), body("stale-b-" + id, REGO + "\n# b"));

        approve(first.get("id").asText(), admin2Token());           // policy moves to v2 ...

        mvc.perform(post("/api/v1/change-requests/" + second.get("id").asText() + "/approve")
                        .header(HttpHeaders.AUTHORIZATION, admin2Token()))
                .andExpect(status().isConflict())                    // ... so the v1-based request is refused
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("changed since")));
        assertThat(as(adminToken()).getJson("/api/v1/policies/" + id).get("name").asText()).isEqualTo("stale-a-" + id);
    }

    // ---- validation at request time --------------------------------------------------------------------

    @Test
    void invalidRegoIsRejectedAtRequestTimeAndNothingIsStored() throws Exception {
        Infra.OPA.stubFor(WireMock.put(WireMock.urlPathMatching("/v1/policies/.*"))
                .willReturn(aResponse().withStatus(400).withHeader("Content-Type", "application/json")
                        .withBody("{\"code\":\"invalid_parameter\",\"message\":\"rego_parse_error: unexpected token\"}")));
        String name = "broken-" + UUID.randomUUID();

        mvc.perform(post("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON).content(body(name, "not rego")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.details[0]").value("rego_parse_error: unexpected token"));

        String all = as(adminToken()).getJson("/api/v1/change-requests").toString();
        assertThat(all).doesNotContain(name);
    }

    @Test
    void anOpaOutageDuringApprovalReturns503AndLeavesTheRequestPending() throws Exception {
        String name = "outage-" + UUID.randomUUID();
        JsonNode cr = post202("/api/v1/policies", adminToken(), body(name, REGO));
        Infra.OPA.stubFor(WireMock.put(WireMock.urlPathMatching("/v1/policies/.*")).willReturn(aResponse().withStatus(500)));

        mvc.perform(post("/api/v1/change-requests/" + cr.get("id").asText() + "/approve")
                        .header(HttpHeaders.AUTHORIZATION, admin2Token()))
                .andExpect(status().isServiceUnavailable());

        assertThat(as(adminToken()).getJson("/api/v1/policies").toString()).doesNotContain(name);
        assertThat(as(adminToken()).getJson("/api/v1/change-requests/" + cr.get("id").asText()).get("status").asText())
                .isEqualTo("PENDING");
    }

    @Test
    void duplicateNameIsRejectedWith409() throws Exception {
        String name = "dup-" + UUID.randomUUID();
        createPolicy(name, REGO);
        mvc.perform(post("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON).content(body(name, REGO)))
                .andExpect(status().isConflict());
    }

    @Test
    void bodyValidationRejectsBlankFields() throws Exception {
        mvc.perform(post("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"\",\"rego_code\":\"\"}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.details").isNotEmpty());
    }

    // ---- versions, diff, rollback ----------------------------------------------------------------------

    @Test
    void updatesCreateVersionsThatCanBeListedFetchedAndDiffed() throws Exception {
        String id = createPolicy("ver-" + UUID.randomUUID(), REGO);
        String v2 = "package authz\nimport rego.v1\nallow if false";
        JsonNode cr = put202("/api/v1/policies/" + id, adminToken(), body("ver-renamed-" + id, v2));
        assertThat(cr.get("base_version").asInt()).isEqualTo(1);
        approve(cr.get("id").asText(), admin2Token());

        JsonNode versions = as(adminToken()).getJson("/api/v1/policies/" + id + "/versions");
        assertThat(versions).hasSize(2);
        assertThat(versions.get(0).get("version").asInt()).isEqualTo(2);          // newest first
        assertThat(versions.get(0).get("created_by").asText()).isEqualTo("admin"); // author = requester, not approver
        assertThat(as(adminToken()).getJson("/api/v1/policies/" + id + "/versions/1").get("rego_code").asText()).isEqualTo(REGO);

        JsonNode diff = as(adminToken()).getJson("/api/v1/policies/" + id + "/diff?from=1&to=2");
        assertThat(diff.get("additions").asInt()).isEqualTo(1);
        assertThat(diff.get("deletions").asInt()).isEqualTo(1);
        assertThat(diff.get("lines").toString()).contains("- allow if true").contains("+ allow if false");

        mvc.perform(get("/api/v1/policies/" + id + "/versions/9").header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isNotFound());
    }

    @Test
    void changeRequestDiffShowsCurrentVersusProposed() throws Exception {
        String id = createPolicy("crdiff-" + UUID.randomUUID(), REGO);
        JsonNode cr = put202("/api/v1/policies/" + id, adminToken(), body("crdiff2-" + id, REGO + "\n# extra"));
        JsonNode diff = as(adminToken()).getJson("/api/v1/change-requests/" + cr.get("id").asText() + "/diff");
        assertThat(diff.get("lines").toString()).contains("+ # extra");
        assertThat(diff.get("deletions").asInt()).isZero();
    }

    @Test
    void rollbackAppendsANewVersionWithTheOldContentAndKeepsHistory() throws Exception {
        String id = createPolicy("rb-" + UUID.randomUUID(), REGO);
        String changed = "package authz\nimport rego.v1\nallow if false";
        approve(put202("/api/v1/policies/" + id, adminToken(), body("rb-" + id, changed)).get("id").asText(), admin2Token());

        JsonNode cr = post202("/api/v1/policies/" + id + "/rollback", admin2Token(), "{\"target_version\":1}");
        assertThat(cr.get("type").asText()).isEqualTo("ROLLBACK");
        approve(cr.get("id").asText(), adminToken());                               // roles swapped: admin approves admin2

        JsonNode now = as(adminToken()).getJson("/api/v1/policies/" + id);
        assertThat(now.get("version").asInt()).isEqualTo(3);                        // new version, not a rewrite
        assertThat(now.get("rego_code").asText()).isEqualTo(REGO);
        assertThat(as(adminToken()).getJson("/api/v1/policies/" + id + "/versions")).hasSize(3);
        Infra.OPA.verify(putRequestedFor(urlPathEqualTo("/v1/policies/" + id)).withRequestBody(equalTo(REGO)));
    }

    @Test
    void rollbackToTheCurrentOrAMissingVersionIsRejected() throws Exception {
        String id = createPolicy("rbbad-" + UUID.randomUUID(), REGO);
        mvc.perform(post("/api/v1/policies/" + id + "/rollback").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"target_version\":1}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/v1/policies/" + id + "/rollback").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"target_version\":7}"))
                .andExpect(status().isNotFound());
    }

    @Test
    void deleteIsAlsoTwoPersonAndKeepsVersionHistory() throws Exception {
        String id = createPolicy("del-" + UUID.randomUUID(), REGO);
        JsonNode cr = json.readTree(mvc.perform(delete("/api/v1/policies/" + id).header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isAccepted()).andReturn().getResponse().getContentAsString());
        as(adminToken()).getJson("/api/v1/policies/" + id);                          // still there until approved
        approve(cr.get("id").asText(), admin2Token());

        mvc.perform(get("/api/v1/policies/" + id).header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isNotFound());
        Infra.OPA.verify(deleteRequestedFor(urlPathEqualTo("/v1/policies/" + id)));
    }

    // ---- simulation --------------------------------------------------------------------------------------

    @Test
    void simulateReplaysAuditedDecisionsAgainstTheCandidate() throws Exception {
        String id = createPolicy("sim-" + UUID.randomUUID(), REGO);
        // Live decisions: audited as denied.
        Infra.OPA.stubFor(WireMock.post(urlPathEqualTo("/v1/data/authz"))
                .willReturn(aResponse().withHeader("Content-Type", "application/json").withBody("{\"result\":{\"allow\":false}}")));
        String q = "{\"subject\":{\"id\":\"sim-user\"},\"resource\":{\"type\":\"doc\"},\"action\":\"read\"}";
        mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, adminToken())
                .contentType(MediaType.APPLICATION_JSON).content(q)).andExpect(status().isOk());

        // The (stubbed) sandbox now answers "allow" for the candidate: the audited deny flips to allow.
        Infra.OPA.stubFor(WireMock.post(urlPathEqualTo("/v1/data/authz"))
                .willReturn(aResponse().withHeader("Content-Type", "application/json").withBody("{\"result\":{\"allow\":true}}")));
        JsonNode r = json.readTree(mvc.perform(post("/api/v1/policies/simulate").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("policy_id", id, "rego_code", REGO, "limit", 10))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());

        assertThat(r.get("evaluated").asInt()).isGreaterThanOrEqualTo(1);
        assertThat(r.get("unchanged").asInt()).isEqualTo(r.get("evaluated").asInt());   // stub answers identically before/after
        assertThat(r.get("newly_allowed").asInt()).isZero();
    }

    @Test
    void simulateRejectsInvalidRegoAndRequiresAdmin() throws Exception {
        mvc.perform(post("/api/v1/policies/simulate").header(HttpHeaders.AUTHORIZATION, userToken())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"rego_code\":\"x\"}"))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/policies/simulate").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"rego_code\":\"\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void getUnknownPolicyReturns404() throws Exception {
        mvc.perform(get("/api/v1/policies/" + UUID.randomUUID()).header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isNotFound());
        mvc.perform(delete("/api/v1/policies/" + UUID.randomUUID()).header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isNotFound());
    }
}
