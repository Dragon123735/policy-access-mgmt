package com.example.pac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.pac.support.AbstractIntegrationTest;
import com.example.pac.support.Infra;
import com.example.pac.support.TestTokens;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import java.util.Date;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;

/** AuthN/AuthZ of the API itself: token validation, 401 vs 403, role + subject enforcement, validation. */
class SecurityIntegrationTest extends AbstractIntegrationTest {

    private static final String SELF_QUERY =
            "{\"subject\":{\"id\":\"user\"},\"resource\":{\"type\":\"doc\"},\"action\":\"read\"}";
    private static final String POLICY_BODY =
            "{\"name\":\"n\",\"description\":\"d\",\"rego_code\":\"package authz\"}";

    private static String bearer(String token) { return "Bearer " + token; }

    // ---- 401: no / bad credentials ------------------------------------------------------------

    @Test
    void allProtectedEndpointsReturn401WithoutToken() throws Exception {
        String id = UUID.randomUUID().toString();
        mvc.perform(post("/api/v1/authorize").contentType(MediaType.APPLICATION_JSON).content(SELF_QUERY))
                .andExpect(status().isUnauthorized())
                .andExpect(header().exists("WWW-Authenticate"));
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
    void tokenSignedByAnUntrustedKeyReturns401() throws Exception {
        RSAKey attacker = TestTokens.newKey("attacker-key");
        String forged = TestTokens.sign(attacker, TestTokens.claims("admin", "ADMIN").build());
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, bearer(forged)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void forgedTokenReusingTheTrustedKidButAttackerKeyReturns401() throws Exception {
        // Same kid as the trusted key, different key material: signature must fail.
        RSAKey attacker = new com.nimbusds.jose.jwk.gen.RSAKeyGenerator(2048).keyID(TestTokens.KEY.getKeyID()).generate();
        String forged = TestTokens.sign(attacker, TestTokens.claims("admin", "ADMIN").build());
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, bearer(forged)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void algorithmConfusionAndUnsignedTokensAreRejected() throws Exception {
        JWTClaimsSet claims = TestTokens.claims("admin", "ADMIN").build();
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, bearer(TestTokens.hs256Forgery(claims))))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, bearer(TestTokens.unsigned(claims))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void expiredTokenReturns401() throws Exception {
        JWTClaimsSet expired = TestTokens.claims("admin", "ADMIN")
                .expirationTime(new Date(System.currentTimeMillis() - 10 * 60_000)).build();
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, bearer(TestTokens.sign(TestTokens.KEY, expired))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void wrongIssuerAndWrongAudienceReturn401() throws Exception {
        JWTClaimsSet wrongIssuer = TestTokens.claims("admin", "ADMIN").issuer("http://evil.example/realms/pac").build();
        JWTClaimsSet wrongAudience = TestTokens.claims("admin", "ADMIN").audience("some-other-api").build();
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, bearer(TestTokens.sign(TestTokens.KEY, wrongIssuer))))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, bearer(TestTokens.sign(TestTokens.KEY, wrongAudience))))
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
    void serviceAccountCannotManagePolicies() throws Exception {
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, TestTokens.service()))
                .andExpect(status().isForbidden());
    }

    @Test
    void validTokenWithoutAnyRolesIsForbidden() throws Exception {
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, TestTokens.bearer("nobody")))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminCanReachAdminEndpoints() throws Exception {
        String admin = adminToken();
        mvc.perform(get("/api/v1/policies").header(HttpHeaders.AUTHORIZATION, admin)).andExpect(status().isOk());
        mvc.perform(get("/api/v1/audit").header(HttpHeaders.AUTHORIZATION, admin)).andExpect(status().isOk());
    }

    // ---- /authorize: who may ask about whom -----------------------------------------------------

    @Test
    void userMayQueryThemselves() throws Exception {
        mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, userToken())
                        .contentType(MediaType.APPLICATION_JSON).content(SELF_QUERY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowed").value(true))
                .andExpect(jsonPath("$.decision_id").exists());
    }

    @Test
    void userMayNotQueryAnotherSubject() throws Exception {
        mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, userToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subject\":{\"id\":\"admin\"},\"resource\":{},\"action\":\"read\"}"))
                .andExpect(status().isForbidden());
        // ...and nothing reached OPA.
        Infra.OPA.verify(0, WireMock.postRequestedFor(WireMock.urlPathEqualTo("/v1/data/authz")));
    }

    @Test
    void userCannotEscalateByClaimingRolesInTheBody() throws Exception {
        mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, userToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subject\":{\"id\":\"user\",\"roles\":[\"ADMIN\"],\"department\":\"hr\"},"
                                + "\"resource\":{},\"action\":\"delete\"}"))
                .andExpect(status().isOk());

        // OPA must have been given the roles/department from the TOKEN, not from the body.
        Infra.OPA.verify(WireMock.postRequestedFor(WireMock.urlPathEqualTo("/v1/data/authz"))
                .withRequestBody(WireMock.matchingJsonPath("$.input.subject.roles[0]", WireMock.equalTo("USER")))
                .withRequestBody(WireMock.matchingJsonPath("$.input.subject.department", WireMock.equalTo("engineering")))
                .withRequestBody(WireMock.notMatching(".*ADMIN.*")));
    }

    @Test
    void userQueryMissingSubjectIdIsForbidden() throws Exception {
        mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, userToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subject\":{\"roles\":[\"USER\"]},\"resource\":{},\"action\":\"read\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminAndServiceAccountMayQueryAnySubject() throws Exception {
        String body = "{\"subject\":{\"id\":\"someone-else\",\"roles\":[\"GUEST\"]},\"resource\":{},\"action\":\"read\"}";
        for (String token : new String[] {adminToken(), TestTokens.service()}) {
            mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, token)
                            .contentType(MediaType.APPLICATION_JSON).content(body))
                    .andExpect(status().isOk());
        }
        // For privileged callers the body's subject is what OPA evaluates.
        Infra.OPA.verify(2, WireMock.postRequestedFor(WireMock.urlPathEqualTo("/v1/data/authz"))
                .withRequestBody(WireMock.matchingJsonPath("$.input.subject.id", WireMock.equalTo("someone-else"))));
    }

    // ---- input validation -----------------------------------------------------------------------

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
    void openApiDocsArePublicAndLoginEndpointIsGone() throws Exception {
        mvc.perform(get("/v3/api-docs")).andExpect(status().isOk());
        // Authentication is the IdP's job now: the app no longer exposes a password endpoint.
        String body = mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"admin\",\"password\":\"admin\"}"))
                .andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain("token");
    }
}
