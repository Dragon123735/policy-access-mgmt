package com.example.pac;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.pac.security.JwtService;
import com.example.pac.support.AbstractIntegrationTest;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;

/** AuthN/AuthZ of the API itself: 401 vs 403, role enforcement, login behaviour, validation. */
class SecurityIntegrationTest extends AbstractIntegrationTest {

    private static final String AUTHORIZE_BODY =
            "{\"subject\":{\"id\":\"alice\",\"roles\":[\"USER\"]},\"resource\":{\"type\":\"doc\"},\"action\":\"read\"}";
    private static final String POLICY_BODY =
            "{\"name\":\"n\",\"description\":\"d\",\"rego_code\":\"package authz\"}";

    @Autowired JwtService jwtService;

    // ---- 401: no / bad credentials ------------------------------------------------------------

    @Test
    void allProtectedEndpointsReturn401WithoutToken() throws Exception {
        String id = UUID.randomUUID().toString();
        mvc.perform(post("/api/v1/authorize").contentType(MediaType.APPLICATION_JSON).content(AUTHORIZE_BODY))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/policies")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/policies/" + id)).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/v1/policies").contentType(MediaType.APPLICATION_JSON).content(POLICY_BODY))
                .andExpect(status().isUnauthorized());
        mvc.perform(put("/api/v1/policies/" + id).contentType(MediaType.APPLICATION_JSON).content(POLICY_BODY))
                .andExpect(status().isUnauthorized());
        mvc.perform(delete("/api/v1/policies/" + id)).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/audit")).andExpect(status().isUnauthorized());
    }

    @Test
    void malformedTokenReturns401() throws Exception {
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, "Bearer not.a.jwt"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void tokenWithWrongSignatureReturns401() throws Exception {
        String foreign = new JwtService(new com.example.pac.config.JwtProperties(
                "a-completely-different-secret-0123456789abcdef", java.time.Duration.ofHours(1), "policy-access-mgmt"))
                .issue("mallory", Set.of("ADMIN"));
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, "Bearer " + foreign))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void expiredTokenReturns401() throws Exception {
        String expired = new JwtService(new com.example.pac.config.JwtProperties(
                "test-secret-test-secret-test-secret-0123456789", java.time.Duration.ofMinutes(-5), "policy-access-mgmt"))
                .issue("admin", Set.of("ADMIN"));
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, "Bearer " + expired))
                .andExpect(status().isUnauthorized());
    }

    // ---- 403: authenticated but not ADMIN -----------------------------------------------------

    @Test
    void nonAdminIsForbiddenFromAdminEndpoints() throws Exception {
        String user = userToken();
        String id = UUID.randomUUID().toString();
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, user)).andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/policies/" + id).header(HttpHeaders.AUTHORIZATION, user)).andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, user)
                .contentType(MediaType.APPLICATION_JSON).content(POLICY_BODY)).andExpect(status().isForbidden());
        mvc.perform(put("/api/v1/policies/" + id).header(HttpHeaders.AUTHORIZATION, user)
                .contentType(MediaType.APPLICATION_JSON).content(POLICY_BODY)).andExpect(status().isForbidden());
        mvc.perform(delete("/api/v1/policies/" + id).header(HttpHeaders.AUTHORIZATION, user)).andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/audit").header(HttpHeaders.AUTHORIZATION, user)).andExpect(status().isForbidden());
    }

    @Test
    void adminCanReachAdminEndpoints() throws Exception {
        String admin = adminToken();
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, admin)).andExpect(status().isOk());
        mvc.perform(get("/api/v1/audit").header(HttpHeaders.AUTHORIZATION, admin)).andExpect(status().isOk());
    }

    @Test
    void regularUserCanCallAuthorize() throws Exception {
        mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, userToken())
                        .contentType(MediaType.APPLICATION_JSON).content(AUTHORIZE_BODY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(true))
                .andExpect(jsonPath("$.decision_id").exists());
    }

    // ---- login --------------------------------------------------------------------------------

    @Test
    void loginSucceedsAndReturnsRoles() throws Exception {
        mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"admin\",\"password\":\"admin\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andExpect(jsonPath("$.roles[0]").value("ADMIN"));
    }

    @Test
    void wrongPasswordAndUnknownUserGetTheSame401() throws Exception {
        String wrongPassword = mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"admin\",\"password\":\"nope\"}"))
                .andExpect(status().isUnauthorized()).andReturn().getResponse().getContentAsString();
        String unknownUser = mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"ghost\",\"password\":\"nope\"}"))
                .andExpect(status().isUnauthorized()).andReturn().getResponse().getContentAsString();
        // Bodies differ only by timestamp; the message must not reveal which part was wrong.
        org.assertj.core.api.Assertions.assertThat(wrongPassword).contains("Invalid username or password");
        org.assertj.core.api.Assertions.assertThat(unknownUser).contains("Invalid username or password");
    }

    @Test
    void loginValidatesInput() throws Exception {
        mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"\",\"password\":\"\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Validation failed"));
    }

    // ---- input validation ---------------------------------------------------------------------

    @Test
    void authorizeRejectsMissingFields() throws Exception {
        mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, userToken())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"action\":\"read\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.details").isNotEmpty());
    }

    @Test
    void authorizeRejectsMalformedJson() throws Exception {
        mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, userToken())
                        .contentType(MediaType.APPLICATION_JSON).content("{not json"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void policyIdMustBeAUuid() throws Exception {
        mvc.perform(get("/api/v1/policies/not-a-uuid").header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andExpect(status().isBadRequest());
    }

    @Test
    void auditPaginationBoundsAreEnforced() throws Exception {
        String admin = adminToken();
        mvc.perform(get("/api/v1/audit?limit=0").header(HttpHeaders.AUTHORIZATION, admin)).andExpect(status().isBadRequest());
        mvc.perform(get("/api/v1/audit?limit=100000").header(HttpHeaders.AUTHORIZATION, admin)).andExpect(status().isBadRequest());
        mvc.perform(get("/api/v1/audit?offset=-1").header(HttpHeaders.AUTHORIZATION, admin)).andExpect(status().isBadRequest());
    }

    @Test
    void swaggerAndOpenApiDocsArePublic() throws Exception {
        mvc.perform(get("/v3/api-docs")).andExpect(status().isOk());
    }
}
