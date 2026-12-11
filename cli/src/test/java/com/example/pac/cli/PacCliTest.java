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
}
