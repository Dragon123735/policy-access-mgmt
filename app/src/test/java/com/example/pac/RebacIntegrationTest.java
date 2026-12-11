package com.example.pac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.pac.support.AbstractIntegrationTest;
import com.example.pac.support.TestTokens;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;

/** Relationship-based access control over HTTP with a real PostgreSQL. */
class RebacIntegrationTest extends AbstractIntegrationTest {

    private static final String DOC = """
        {"config":{"relations":{"parent":{},"owner":{},
          "editor":{"union":[{"this":{}},{"computed_userset":{"relation":"owner"}}]},
          "viewer":{"union":[{"this":{}},{"computed_userset":{"relation":"editor"}},
                             {"tuple_to_userset":{"tupleset":"parent","computed_userset":"viewer"}}]}}}}""";
    private static final String FOLDER = "{\"config\":{\"relations\":{\"viewer\":{}}}}";
    private static final String GROUP = "{\"config\":{\"relations\":{\"member\":{}}}}";

    private String run;   // unique per test so shared-DB tests never collide

    @BeforeEach
    void schema() throws Exception {
        run = UUID.randomUUID().toString().substring(0, 8);
        for (String[] ns : new String[][] {{"doc", DOC}, {"folder", FOLDER}, {"group", GROUP}}) {
            mvc.perform(put("/api/v1/rebac/namespaces/" + ns[0]).header(HttpHeaders.AUTHORIZATION, adminToken())
                    .contentType(MediaType.APPLICATION_JSON).content(ns[1])).andExpect(status().isOk());
        }
    }

    private void write(String object, String relation, String subject) throws Exception {
        mvc.perform(post("/api/v1/rebac/tuples").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(java.util.Map.of("object", object, "relation", relation, "subject", subject))))
                .andExpect(status().isCreated());
    }

    private JsonNode check(String token, String object, String relation, String subject) throws Exception {
        return json.readTree(mvc.perform(post("/api/v1/rebac/check").header(HttpHeaders.AUTHORIZATION, token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(java.util.Map.of("object", object, "relation", relation, "subject", subject))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }

    @Test
    void inheritedAccessIsGrantedAndProven() throws Exception {
        write("doc:d" + run, "parent", "folder:f" + run);
        write("folder:f" + run, "viewer", "user:alice" + run);

        JsonNode r = check(adminToken(), "doc:d" + run, "viewer", "user:alice" + run);
        assertThat(r.get("allowed").asBoolean()).isTrue();
        assertThat(r.get("proof").toString()).contains("parent folder:f" + run);
        assertThat(check(adminToken(), "doc:d" + run, "viewer", "user:bob" + run).get("allowed").asBoolean()).isFalse();
        assertThat(check(adminToken(), "doc:d" + run, "editor", "user:alice" + run).get("allowed").asBoolean()).isFalse();
    }

    @Test
    void groupMembershipUsersetsWork() throws Exception {
        write("doc:d" + run, "viewer", "group:g" + run + "#member");
        write("group:g" + run, "member", "user:carol" + run);
        assertThat(check(adminToken(), "doc:d" + run, "viewer", "user:carol" + run).get("allowed").asBoolean()).isTrue();
    }

    @Test
    void deletingATupleRevokesAccess() throws Exception {
        write("doc:d" + run, "owner", "user:dan" + run);
        assertThat(check(adminToken(), "doc:d" + run, "viewer", "user:dan" + run).get("allowed").asBoolean()).isTrue();
        mvc.perform(delete("/api/v1/rebac/tuples").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"object\":\"doc:d" + run + "\",\"relation\":\"owner\",\"subject\":\"user:dan" + run + "\"}"))
                .andExpect(status().isNoContent());
        assertThat(check(adminToken(), "doc:d" + run, "viewer", "user:dan" + run).get("allowed").asBoolean()).isFalse();
    }

    // ---- who may ask what ------------------------------------------------------------------------------

    @Test
    void ordinaryUsersMayOnlyCheckThemselves() throws Exception {
        write("doc:d" + run, "viewer", "user:user");
        String user = userToken();
        assertThat(check(user, "doc:d" + run, "viewer", "user:user").get("allowed").asBoolean()).isTrue();
        mvc.perform(post("/api/v1/rebac/check").header(HttpHeaders.AUTHORIZATION, user)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"object\":\"doc:d" + run + "\",\"relation\":\"viewer\",\"subject\":\"user:someone-else\"}"))
                .andExpect(status().isForbidden());
        // a userset subject is not "self" either
        mvc.perform(post("/api/v1/rebac/check").header(HttpHeaders.AUTHORIZATION, user)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"object\":\"doc:d" + run + "\",\"relation\":\"viewer\",\"subject\":\"user:user#member\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void theServiceAccountMayCheckAnyoneButCannotManageTuples() throws Exception {
        write("doc:d" + run, "viewer", "user:erin" + run);
        String svc = TestTokens.service();
        assertThat(check(svc, "doc:d" + run, "viewer", "user:erin" + run).get("allowed").asBoolean()).isTrue();
        mvc.perform(post("/api/v1/rebac/tuples").header(HttpHeaders.AUTHORIZATION, svc).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"object\":\"doc:x\",\"relation\":\"viewer\",\"subject\":\"user:y\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void schemaTupleManagementAndExpandAreAdminOnly() throws Exception {
        String user = userToken();
        mvc.perform(put("/api/v1/rebac/namespaces/evil").header(HttpHeaders.AUTHORIZATION, user)
                .contentType(MediaType.APPLICATION_JSON).content(GROUP)).andExpect(status().isForbidden());
        mvc.perform(get("/api/v1/rebac/tuples?objectType=doc").header(HttpHeaders.AUTHORIZATION, user)).andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/rebac/expand").header(HttpHeaders.AUTHORIZATION, user)
                .contentType(MediaType.APPLICATION_JSON).content("{\"object\":\"doc:a\",\"relation\":\"viewer\"}")).andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/rebac/check").contentType(MediaType.APPLICATION_JSON)
                .content("{\"object\":\"doc:a\",\"relation\":\"viewer\",\"subject\":\"user:u\"}")).andExpect(status().isUnauthorized());
    }

    // ---- validation ------------------------------------------------------------------------------------

    @Test
    void tuplesAreValidatedAgainstTheSchema() throws Exception {
        String admin = adminToken();
        // computed-only relations cannot be assigned
        String schema = "{\"config\":{\"relations\":{\"owner\":{},\"boss\":{\"union\":[{\"computed_userset\":{\"relation\":\"owner\"}}]}}}}";
        mvc.perform(put("/api/v1/rebac/namespaces/team").header(HttpHeaders.AUTHORIZATION, admin)
                .contentType(MediaType.APPLICATION_JSON).content(schema)).andExpect(status().isOk());
        for (String bad : new String[] {
                "{\"object\":\"team:t\",\"relation\":\"boss\",\"subject\":\"user:u\"}",       // computed only
                "{\"object\":\"team:t\",\"relation\":\"nope\",\"subject\":\"user:u\"}",       // unknown relation
                "{\"object\":\"ghost:t\",\"relation\":\"owner\",\"subject\":\"user:u\"}",     // unknown namespace
                "{\"object\":\"team\",\"relation\":\"owner\",\"subject\":\"user:u\"}",        // malformed object
                "{\"object\":\"team:t\",\"relation\":\"owner\",\"subject\":\"u\"}",           // malformed subject
                "{\"object\":\"team:t\",\"relation\":\"Owner!\",\"subject\":\"user:u\"}"}) {  // bad relation name
            mvc.perform(post("/api/v1/rebac/tuples").header(HttpHeaders.AUTHORIZATION, admin)
                    .contentType(MediaType.APPLICATION_JSON).content(bad)).andExpect(status().isBadRequest());
        }
    }

    @Test
    void duplicateTuplesConflictAndMissingOnesAre404() throws Exception {
        write("doc:d" + run, "viewer", "user:fay" + run);
        mvc.perform(post("/api/v1/rebac/tuples").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"object\":\"doc:d" + run + "\",\"relation\":\"viewer\",\"subject\":\"user:fay" + run + "\"}"))
                .andExpect(status().isConflict());
        mvc.perform(delete("/api/v1/rebac/tuples").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"object\":\"doc:d" + run + "\",\"relation\":\"viewer\",\"subject\":\"user:nobody\"}"))
                .andExpect(status().isNotFound());
    }

    @Test
    void invalidSchemasAreRejectedWithAMessage() throws Exception {
        mvc.perform(put("/api/v1/rebac/namespaces/broken").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"config\":{\"relations\":{\"a\":{\"union\":[{\"computed_userset\":{\"relation\":\"missing\"}}]}}}}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("unknown relation 'missing'")));
        mvc.perform(put("/api/v1/rebac/namespaces/Bad-Name").header(HttpHeaders.AUTHORIZATION, adminToken())
                .contentType(MediaType.APPLICATION_JSON).content(GROUP)).andExpect(status().is4xxClientError());
    }

    // ---- list-objects, expand, audit -------------------------------------------------------------------

    @Test
    void listObjectsReturnsOnlyWhatTheSubjectCanReach() throws Exception {
        write("doc:a" + run, "viewer", "user:user");
        write("doc:b" + run, "owner", "user:user");
        write("doc:c" + run, "viewer", "user:other" + run);
        JsonNode r = json.readTree(mvc.perform(post("/api/v1/rebac/list-objects").header(HttpHeaders.AUTHORIZATION, userToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"object_type\":\"doc\",\"relation\":\"viewer\",\"subject\":\"user:user\",\"limit\":1000}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(r.get("objects").toString()).contains("doc:a" + run, "doc:b" + run).doesNotContain("doc:c" + run);
    }

    @Test
    void expandShowsEverySubjectWithAccess() throws Exception {
        write("doc:d" + run, "owner", "user:gus" + run);
        write("doc:d" + run, "viewer", "group:g" + run + "#member");
        write("group:g" + run, "member", "user:hana" + run);
        JsonNode r = json.readTree(mvc.perform(post("/api/v1/rebac/expand").header(HttpHeaders.AUTHORIZATION, adminToken())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"object\":\"doc:d" + run + "\",\"relation\":\"viewer\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(r.get("subjects").toString()).contains("user:gus" + run, "user:hana" + run);
    }

    @Test
    void relationshipChecksAreWrittenToTheAuditChain() throws Exception {
        write("doc:d" + run, "viewer", "user:ivy" + run);
        JsonNode r = check(adminToken(), "doc:d" + run, "viewer", "user:ivy" + run);
        JsonNode items = json.readTree(mvc.perform(get("/api/v1/audit?limit=5").header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andReturn().getResponse().getContentAsString()).get("items");
        JsonNode mine = null;
        for (JsonNode i : items) if (i.get("decision_id").asText().equals(r.get("decision_id").asText())) mine = i;
        assertThat(mine).isNotNull();
        assertThat(mine.get("kind").asText()).isEqualTo("REBAC");
        assertThat(mine.get("allowed").asBoolean()).isTrue();
        assertThat(json.readTree(mvc.perform(get("/api/v1/audit/verify").header(HttpHeaders.AUTHORIZATION, adminToken()))
                .andReturn().getResponse().getContentAsString()).get("valid").asBoolean()).isTrue();
    }
}
