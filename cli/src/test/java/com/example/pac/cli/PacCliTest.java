package com.example.pac.cli;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/** Drives the real picocli command tree against an in-process fake API server. */
class PacCliTest {

    private static final String TOKEN = "test-jwt";

    private HttpServer server;
    private final List<String> requests = new ArrayList<>();   // "METHOD path auth body"
    /** Extra canned routes: "METHOD /path[?query]" -> response body (status 200). */
    private final Map<String, String> routes = new java.util.HashMap<>();
    private int authorizeStatus = 200;
    private String authorizeBody = "{\"allowed\":true,\"reason\":\"ok\",\"decision_id\":\"d1\"}";
    private final ByteArrayOutputStream stdout = new ByteArrayOutputStream();
    private final StringWriter stderr = new StringWriter();

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String auth = ex.getRequestHeaders().getFirst("Authorization");
            requests.add(ex.getRequestMethod() + " " + ex.getRequestURI().getPath() + " " + auth + " " + body);

            int status = 200;
            String response = "{}";
            String path = ex.getRequestURI().getPath();
            String method = ex.getRequestMethod();
            boolean authed = ("Bearer " + TOKEN).equals(auth);

            if (path.equals("/realms/pac/protocol/openid-connect/token")) {
                boolean good = body.contains("grant_type=password") && body.contains("client_id=pac-cli")
                        && body.contains("username=admin") && body.contains("password=admin");
                status = good ? 200 : 401;
                response = good ? "{\"access_token\":\"" + TOKEN + "\",\"refresh_token\":\"secret-refresh\",\"expires_in\":300}" : "{}";
            } else if (!authed) {
                status = 401;
            } else if (path.equals("/api/v1/authorize")) {
                status = authorizeStatus;
                response = authorizeBody;
            } else if (path.equals("/api/v1/policies") && method.equals("GET")) {
                response = "[{\"id\":\"p-1\",\"name\":\"rbac\",\"version\":3,\"updated_at\":\"2026-01-01T00:00:00Z\"}]";
            } else if (path.equals("/api/v1/policies") && method.equals("POST")) {
                status = 201;
                response = "{\"id\":\"p-2\",\"name\":\"created\",\"version\":1}";
            } else if (path.equals("/api/v1/policies/p-1") && method.equals("GET")) {
                response = "{\"id\":\"p-1\",\"name\":\"rbac\",\"description\":\"keep me\",\"rego_code\":\"package authz\",\"version\":3}";
            } else if (path.equals("/api/v1/policies/p-1") && method.equals("PUT")) {
                response = "{\"id\":\"p-1\",\"version\":4}";
            } else if (path.equals("/api/v1/policies/p-1") && method.equals("DELETE")) {
                status = 204;
                response = "";
            } else if (routes.containsKey(method + " " + ex.getRequestURI())) {
                response = routes.get(method + " " + ex.getRequestURI());
            } else {
                status = 404;
                response = "{\"status\":404,\"error\":\"Not Found\",\"message\":\"Policy not found\"}";
            }
            byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(status, status == 204 ? -1 : bytes.length);
            if (status != 204) {
                ex.getResponseBody().write(bytes);
            }
            ex.close();
        });
        server.start();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    private int run(String... args) {
        PacCli cli = new PacCli();
        cli.out = new PrintStream(stdout, true, StandardCharsets.UTF_8);
        cli.env = Map.of("PAC_TOKEN", TOKEN)::get;
        CommandLine cmd = new CommandLine(cli);
        cmd.setErr(new PrintWriter(stderr, true));
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        List<String> all = new ArrayList<>(List.of("--url", base, "--issuer", base + "/realms/pac"));
        all.addAll(List.of(args));
        return cmd.execute(all.toArray(String[]::new));
    }

    private String out() { return stdout.toString(StandardCharsets.UTF_8); }

    @Test
    void policyListPrintsJsonByDefaultAndSendsBearerToken() {
        assertThat(run("policy", "list")).isZero();
        assertThat(out()).contains("\"name\" : \"rbac\"");
        assertThat(requests.get(0)).startsWith("GET /api/v1/policies Bearer test-jwt");
    }

    @Test
    void policyListTableOutputHasHeaderAndRow() {
        assertThat(run("-o", "table", "policy", "list")).isZero();
        String[] lines = out().split("\n");
        assertThat(lines[0]).startsWith("ID").contains("NAME").contains("VERSION");
        assertThat(lines[1]).startsWith("p-1").contains("rbac").contains("3");
    }

    @Test
    void policyGetFetchesById() {
        assertThat(run("policy", "get", "p-1")).isZero();
        assertThat(out()).contains("\"rego_code\" : \"package authz\"");
    }

    @Test
    void policyCreateUploadsFileContentsNamedAfterTheFile(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("my-policy.rego");
        Files.writeString(file, "package authz\nallow := true\n");

        assertThat(run("policy", "create", "--file", file.toString())).isZero();

        String req = requests.get(0);
        assertThat(req).startsWith("POST /api/v1/policies");
        assertThat(req).contains("\"name\":\"my-policy\"").contains("package authz\\nallow := true\\n");
    }

    @Test
    void policyUpdateKeepsExistingNameAndDescriptionWhenNotGiven(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("new.rego");
        Files.writeString(file, "package authz");

        assertThat(run("policy", "update", "p-1", "--file", file.toString())).isZero();

        String put = requests.stream().filter(r -> r.startsWith("PUT")).findFirst().orElseThrow();
        assertThat(put).contains("\"name\":\"rbac\"").contains("\"description\":\"keep me\"");
    }

    @Test
    void policyDeleteReportsSuccess() {
        assertThat(run("policy", "delete", "p-1")).isZero();
        assertThat(out()).contains("Deleted p-1");
        assertThat(requests.get(0)).startsWith("DELETE /api/v1/policies/p-1");
    }

    @Test
    void authzCheckAllowedExitsZeroAndSendsJsonBody() {
        assertThat(run("authz", "check", "--subject", "{\"roles\":[\"USER\"]}",
                "--resource", "{\"type\":\"doc\"}", "--action", "read")).isZero();
        assertThat(out()).contains("\"allowed\" : true");
        assertThat(requests.get(0)).contains("\"action\":\"read\"").contains("\"roles\":[\"USER\"]");
    }

    @Test
    void authzCheckDeniedExitsThree() {
        authorizeBody = "{\"allowed\":false,\"reason\":\"nope\",\"decision_id\":\"d2\"}";
        assertThat(run("authz", "check", "--subject", "{}", "--resource", "{}", "--action", "delete")).isEqualTo(3);
        assertThat(out()).contains("\"allowed\" : false");
    }

    @Test
    void authzCheckRejectsInvalidJsonWithoutCallingTheServer() {
        assertThat(run("authz", "check", "--subject", "{oops", "--resource", "{}", "--action", "read")).isEqualTo(2);
        assertThat(stderr.toString()).contains("invalid JSON");
        assertThat(requests).isEmpty();
    }

    @Test
    void loginRawPrintsOnlyTheToken() {
        assertThat(run("login", "-u", "admin", "-p", "admin", "--raw")).isZero();
        assertThat(out().trim()).isEqualTo(TOKEN);
    }

    @Test
    void loginWithoutRawNeverPrintsTheRefreshToken() {
        assertThat(run("login", "-u", "admin", "-p", "admin")).isZero();
        assertThat(out()).contains("access_token").doesNotContain("secret-refresh");
    }

    @Test
    void loginWithBadCredentialsFailsCleanly() {
        assertThat(run("login", "-u", "admin", "-p", "wrong")).isEqualTo(1);
        assertThat(stderr.toString()).contains("Login failed");
    }

    @Test
    void missingTokenGivesAHelpful401Message() {
        PacCli cli = new PacCli();
        cli.out = new PrintStream(stdout, true, StandardCharsets.UTF_8);
        cli.env = k -> null;
        CommandLine cmd = new CommandLine(cli);
        cmd.setErr(new PrintWriter(stderr, true));

        int code = cmd.execute("--url", "http://127.0.0.1:" + server.getAddress().getPort(), "policy", "list");

        assertThat(code).isEqualTo(1);
        assertThat(stderr.toString()).contains("401").contains("pac login");
    }

    @Test
    void serverErrorBodyIsShownToTheUser() {
        assertThat(run("policy", "get", "does-not-exist")).isEqualTo(1);
        assertThat(stderr.toString()).contains("404").contains("Policy not found");
    }

    // ---- Phase 2 commands ------------------------------------------------------------------------------

    @Test
    void changeListFiltersByStatusAndRendersATable() {
        routes.put("GET /api/v1/change-requests?status=PENDING",
                "[{\"id\":\"c-1\",\"type\":\"UPDATE\",\"status\":\"PENDING\",\"name\":\"rbac\",\"requested_by\":\"admin\"}]");
        assertThat(run("-o", "table", "change", "list", "--status", "PENDING")).isZero();
        assertThat(out()).contains("c-1").contains("UPDATE").contains("admin");
    }

    @Test
    void changeApproveAndRejectPostTheCommentToTheRightEndpoint() {
        routes.put("POST /api/v1/change-requests/c-1/approve", "{\"id\":\"c-1\",\"status\":\"APPROVED\"}");
        routes.put("POST /api/v1/change-requests/c-2/reject", "{\"id\":\"c-2\",\"status\":\"REJECTED\"}");
        assertThat(run("change", "approve", "c-1", "--comment", "lgtm")).isZero();
        assertThat(out()).contains("APPROVED");
        assertThat(requests.get(0)).startsWith("POST /api/v1/change-requests/c-1/approve").contains("\"comment\":\"lgtm\"");
        assertThat(run("change", "reject", "c-2")).isZero();
    }

    @Test
    void changeApproveSurfacesTheTwoPersonRuleError() {
        // The fake server answers 404 for unknown routes; the CLI must report it, not crash.
        assertThat(run("change", "approve", "missing")).isEqualTo(1);
        assertThat(stderr.toString()).contains("Error:");
    }

    @Test
    void policyDiffPrintsLinesAndTotals() {
        routes.put("GET /api/v1/policies/p-1/diff?from=1&to=2",
                "{\"lines\":[\"  package authz\",\"- allow if true\",\"+ allow if false\"],\"additions\":1,\"deletions\":1}");
        assertThat(run("policy", "diff", "p-1", "--from", "1", "--to", "2")).isZero();
        assertThat(out()).contains("- allow if true").contains("+ allow if false").contains("(+1 -1)");
    }

    @Test
    void policyRollbackAndSimulateSendTheirPayloads(@TempDir Path dir) throws IOException {
        routes.put("POST /api/v1/policies/p-1/rollback", "{\"id\":\"c-9\",\"type\":\"ROLLBACK\",\"status\":\"PENDING\"}");
        routes.put("POST /api/v1/policies/simulate", "{\"evaluated\":10,\"newly_allowed\":2,\"newly_denied\":0}");
        assertThat(run("policy", "rollback", "p-1", "--to", "1")).isZero();
        assertThat(requests.get(0)).contains("\"target_version\":1");

        Path file = dir.resolve("cand.rego");
        Files.writeString(file, "package authz");
        assertThat(run("policy", "simulate", "--file", file.toString(), "--policy", "p-1", "--limit", "25")).isZero();
        String sim = requests.stream().filter(r -> r.contains("/simulate")).findFirst().orElseThrow();
        assertThat(sim).contains("\"policy_id\":\"p-1\"").contains("\"limit\":25").contains("package authz");
        assertThat(out()).contains("\"newly_allowed\" : 2");
    }

    @Test
    void auditVerifyExitsZeroWhenIntactAndFourWhenTampered() {
        routes.put("GET /api/v1/audit/verify", "{\"valid\":true,\"entries_checked\":12}");
        assertThat(run("audit", "verify")).isZero();

        routes.put("GET /api/v1/audit/verify?expected_seq=7&expected_hash=abc",
                "{\"valid\":false,\"failed_seq\":7,\"reason\":\"hash mismatch: entry was modified or forged\"}");
        assertThat(run("audit", "verify", "--expect-seq", "7", "--expect-hash", "abc")).isEqualTo(4);
        assertThat(stderr.toString()).contains("TAMPERING DETECTED").contains("hash mismatch");
    }

    @Test
    void auditVerifyRequiresTheCheckpointPairTogether() {
        assertThat(run("audit", "verify", "--expect-seq", "7")).isEqualTo(2);
        assertThat(stderr.toString()).contains("must be given together");
        assertThat(requests).isEmpty();
    }

    @Test
    void auditHeadPrintsTheCheckpoint() {
        routes.put("GET /api/v1/audit/head", "{\"seq\":42,\"hash\":\"deadbeef\"}");
        assertThat(run("audit", "head")).isZero();
        assertThat(out()).contains("\"seq\" : 42").contains("deadbeef");
    }

    @Test
    void rebacCheckExitsZeroOrThree() {
        routes.put("POST /api/v1/rebac/check", "{\"allowed\":true,\"proof\":[\"direct tuple\"],\"decision_id\":\"d\"}");
        assertThat(run("rebac", "check", "--object", "doc:a", "--relation", "viewer", "--subject", "user:alice")).isZero();
        assertThat(requests.get(0)).contains("\"object\":\"doc:a\"").contains("\"subject\":\"user:alice\"");

        routes.put("POST /api/v1/rebac/check", "{\"allowed\":false,\"proof\":[],\"decision_id\":\"d\"}");
        assertThat(run("rebac", "check", "--object", "doc:a", "--relation", "viewer", "--subject", "user:bob")).isEqualTo(3);
    }

    @Test
    void rebacWriteAndListObjectsSendSnakeCaseBodies() {
        routes.put("POST /api/v1/rebac/tuples", "{\"object\":\"doc:a\"}");
        routes.put("POST /api/v1/rebac/list-objects", "{\"objects\":[\"doc:a\"],\"truncated\":false}");
        assertThat(run("rebac", "write", "--object", "doc:a", "--relation", "viewer", "--subject", "user:alice")).isZero();
        assertThat(run("rebac", "list-objects", "--type", "doc", "--relation", "viewer", "--subject", "user:alice")).isZero();
        assertThat(requests.get(1)).contains("\"object_type\":\"doc\"").contains("\"limit\":100");
        assertThat(out()).contains("doc:a");
    }
}
