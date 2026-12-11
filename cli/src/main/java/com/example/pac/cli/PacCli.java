package com.example.pac.cli;

import com.example.pac.cli.ApiClient.ApiException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.function.UnaryOperator;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

/**
 * Command-line client for the Policy-as-Code API.
 *
 * <pre>
 *   export PAC_URL=http://localhost:8080
 *   export PAC_TOKEN=$(pac login -u admin -p admin --raw)
 *   pac policy list
 *   pac authz check --subject '{"roles":["USER"]}' --resource '{}' --action read
 * </pre>
 */
@Command(name = "pac", mixinStandardHelpOptions = true, version = "pac 1.0.0",
        description = "Manage policies and test authorization decisions.",
        subcommands = {PacCli.Login.class, PacCli.PolicyCmd.class, PacCli.AuthzCmd.class, PacCli.ChangeCmd.class,
                PacCli.AuditCmd.class, PacCli.RebacCmd.class})
public class PacCli implements Runnable {

    @Option(names = "--url", description = "API base URL (env PAC_URL, default http://localhost:8080)")
    String url;

    @Option(names = "--issuer", description = "OIDC issuer URL (env PAC_ISSUER, default http://localhost:8180/realms/pac)")
    String issuer;

    @Option(names = "--token", description = "Access token (env PAC_TOKEN)")
    String token;

    @Option(names = {"-o", "--output"}, defaultValue = "json", description = "Output format: json | table")
    String output;

    @Spec CommandSpec spec;

    /** Overridable for tests. */
    PrintStream out = System.out;
    UnaryOperator<String> env = System::getenv;

    @Override
    public void run() {
        spec.commandLine().usage(out);
    }

    ApiClient client() {
        String u = url != null ? url : env.apply("PAC_URL");
        String t = token != null ? token : env.apply("PAC_TOKEN");
        return new ApiClient(u == null || u.isBlank() ? "http://localhost:8080" : u, t);
    }

    String issuerUrl() {
        String i = issuer != null ? issuer : env.apply("PAC_ISSUER");
        String url = i == null || i.isBlank() ? "http://localhost:8180/realms/pac" : i;
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    static PacCli root(CommandSpec spec) {
        return (PacCli) spec.root().userObject();
    }

    // ------------------------------------------------------------------------------------------

    abstract static class Base implements Callable<Integer> {
        @Spec CommandSpec spec;

        PacCli root() { return PacCli.root(spec); }

        abstract void execute(PacCli root, ApiClient api) throws IOException;

        @Override
        public Integer call() {
            PacCli root = root();
            try {
                execute(root, root.client());
                return 0;
            } catch (ApiException | IOException e) {
                spec.commandLine().getErr().println("Error: " + e.getMessage());
                return 1;
            }
        }
    }

    @Command(name = "login", description = "Get an access token from the OIDC provider (dev: password grant).")
    static class Login extends Base {
        @Option(names = {"-u", "--username"}, required = true) String username;
        @Option(names = {"-p", "--password"}, required = true, arity = "0..1", interactive = true,
                description = "Password (prompted if omitted)") char[] password;
        @Option(names = "--client-id", defaultValue = "pac-cli", description = "OIDC client id") String clientId;
        @Option(names = "--raw", description = "Print only the access token (handy for $(...))") boolean raw;

        @Override
        void execute(PacCli root, ApiClient api) {
            JsonNode res = api.postForm(root.issuerUrl() + "/protocol/openid-connect/token", java.util.Map.of(
                    "grant_type", "password", "client_id", clientId,
                    "username", username, "password", new String(password)));
            String token = res.path("access_token").asText();
            if (token.isEmpty()) {
                throw new ApiException("Identity provider did not return an access token");
            }
            if (raw) {
                root.out.println(token);
            } else {
                // The refresh token is deliberately not printed: it is a long-lived credential.
                root.out.println(api.mapper().createObjectNode()
                        .put("access_token", token).put("expires_in", res.path("expires_in").asInt()).toPrettyString());
            }
        }
    }

    // ---- policy ------------------------------------------------------------------------------

    @Command(name = "policy", description = "Manage policies (ADMIN).",
            subcommands = {PolicyCmd.ListCmd.class, PolicyCmd.GetCmd.class, PolicyCmd.CreateCmd.class,
                    PolicyCmd.UpdateCmd.class, PolicyCmd.DeleteCmd.class, PolicyCmd.VersionsCmd.class,
                    PolicyCmd.DiffCmd.class, PolicyCmd.RollbackCmd.class, PolicyCmd.SimulateCmd.class})
    static class PolicyCmd implements Runnable {
        @Spec CommandSpec spec;

        @Override public void run() { spec.commandLine().usage(root(spec).out); }

        @Command(name = "list", description = "List policies.")
        static class ListCmd extends Base {
            @Override void execute(PacCli root, ApiClient api) {
                JsonNode res = api.request("GET", "/api/v1/policies", null);
                if ("table".equals(root.output)) {
                    root.out.print(Table.render(res, List.of("id", "name", "version", "updated_at")));
                } else {
                    root.out.println(res.toPrettyString());
                }
            }
        }

        @Command(name = "get", description = "Show one policy.")
        static class GetCmd extends Base {
            @Parameters(index = "0", paramLabel = "<id>") String id;
            @Override void execute(PacCli root, ApiClient api) {
                JsonNode res = api.request("GET", "/api/v1/policies/" + id, null);
                if ("table".equals(root.output)) {
                    root.out.print(Table.render(api.mapper().createArrayNode().add(res),
                            List.of("id", "name", "version", "updated_at")));
                    root.out.println("\n" + res.path("rego_code").asText());
                } else {
                    root.out.println(res.toPrettyString());
                }
            }
        }

        @Command(name = "create", description = "Create a policy from a Rego file.")
        static class CreateCmd extends Base {
            @Option(names = "--file", required = true, description = "Path to a .rego file") Path file;
            @Option(names = "--name", description = "Policy name (default: file name without extension)") String name;
            @Option(names = "--description", defaultValue = "") String description;
            @Override void execute(PacCli root, ApiClient api) throws IOException {
                JsonNode res = api.request("POST", "/api/v1/policies", payload(api, file, name, description));
                root.out.println(res.toPrettyString());
            }
        }

        @Command(name = "update", description = "Replace a policy's Rego from a file.")
        static class UpdateCmd extends Base {
            @Parameters(index = "0", paramLabel = "<id>") String id;
            @Option(names = "--file", required = true, description = "Path to a .rego file") Path file;
            @Option(names = "--name", description = "New name (default: keep the current name)") String name;
            @Option(names = "--description", description = "New description (default: keep)") String description;
            @Override void execute(PacCli root, ApiClient api) throws IOException {
                // PUT replaces the whole resource, so fetch current values for fields not supplied.
                JsonNode current = api.request("GET", "/api/v1/policies/" + id, null);
                String n = name != null ? name : current.path("name").asText();
                String d = description != null ? description : current.path("description").asText("");
                root.out.println(api.request("PUT", "/api/v1/policies/" + id, payload(api, file, n, d)).toPrettyString());
            }
        }

        @Command(name = "delete", description = "Delete a policy.")
        static class DeleteCmd extends Base {
            @Parameters(index = "0", paramLabel = "<id>") String id;
            @Override void execute(PacCli root, ApiClient api) {
                api.request("DELETE", "/api/v1/policies/" + id, null);
                root.out.println("Deleted " + id);
            }
        }

        @Command(name = "versions", description = "Show a policy's version history (newest first).")
        static class VersionsCmd extends Base {
            @Parameters(index = "0", paramLabel = "<id>") String id;
            @Override void execute(PacCli root, ApiClient api) {
                JsonNode res = api.request("GET", "/api/v1/policies/" + id + "/versions", null);
                if ("table".equals(root.output)) {
                    root.out.print(Table.render(res, List.of("version", "name", "created_by", "created_at")));
                } else {
                    root.out.println(res.toPrettyString());
                }
            }
        }

        @Command(name = "diff", description = "Line diff between two versions of a policy.")
        static class DiffCmd extends Base {
            @Parameters(index = "0", paramLabel = "<id>") String id;
            @Option(names = "--from", required = true) int from;
            @Option(names = "--to", required = true) int to;
            @Override void execute(PacCli root, ApiClient api) {
                JsonNode res = api.request("GET", "/api/v1/policies/" + id + "/diff?from=" + from + "&to=" + to, null);
                res.path("lines").forEach(l -> root.out.println(l.asText()));
                root.out.println("(+" + res.path("additions").asInt() + " -" + res.path("deletions").asInt() + ")");
            }
        }

        @Command(name = "rollback", description = "Propose restoring an earlier version (creates a change request).")
        static class RollbackCmd extends Base {
            @Parameters(index = "0", paramLabel = "<id>") String id;
            @Option(names = "--to", required = true, description = "Version number to restore") int to;
            @Override void execute(PacCli root, ApiClient api) {
                root.out.println(api.request("POST", "/api/v1/policies/" + id + "/rollback",
                        api.mapper().createObjectNode().put("target_version", to)).toPrettyString());
            }
        }

        @Command(name = "simulate", description = "Dry run: replay recent audited decisions against a candidate policy.")
        static class SimulateCmd extends Base {
            @Option(names = "--file", required = true, description = "Candidate .rego file") Path file;
            @Option(names = "--policy", description = "Id of the policy the candidate would replace (omit for a new policy)") String policyId;
            @Option(names = "--limit", defaultValue = "100", description = "How many recent decisions to replay (1-500)") int limit;
            @Override void execute(PacCli root, ApiClient api) throws IOException {
                ObjectNode body = api.mapper().createObjectNode()
                        .put("rego_code", Files.readString(file, StandardCharsets.UTF_8)).put("limit", limit);
                if (policyId != null) body.put("policy_id", policyId);
                root.out.println(api.request("POST", "/api/v1/policies/simulate", body).toPrettyString());
            }
        }

        static ObjectNode payload(ApiClient api, Path file, String name, String description) throws IOException {
            String rego = Files.readString(file, StandardCharsets.UTF_8);
            String fileName = file.getFileName().toString();
            String n = name != null ? name : fileName.replaceFirst("\\.rego$", "");
            return api.mapper().createObjectNode()
                    .put("name", n).put("description", description).put("rego_code", rego);
        }
    }

    // ---- authz -------------------------------------------------------------------------------

    @Command(name = "authz", description = "Test authorization decisions.",
            subcommands = {AuthzCmd.Check.class})
    static class AuthzCmd implements Runnable {
        @Spec CommandSpec spec;

        @Override public void run() { spec.commandLine().usage(root(spec).out); }

        @Command(name = "check", description = "Evaluate an authorization request. Exit code 0 = allowed, 3 = denied.")
        static class Check implements Callable<Integer> {
            @Spec CommandSpec spec;
            @Option(names = "--subject", required = true, description = "Subject JSON, e.g. '{\"roles\":[\"USER\"]}'") String subject;
            @Option(names = "--resource", required = true, description = "Resource JSON") String resource;
            @Option(names = "--action", required = true) String action;
            @Option(names = "--context", defaultValue = "{}", description = "Optional context JSON") String context;

            @Override
            public Integer call() {
                PacCli root = PacCli.root(spec);
                try {
                    ApiClient api = root.client();
                    ObjectNode body = api.mapper().createObjectNode();
                    body.set("subject", api.mapper().readTree(subject));
                    body.set("resource", api.mapper().readTree(resource));
                    body.put("action", action);
                    body.set("context", api.mapper().readTree(context));
                    JsonNode res = api.request("POST", "/api/v1/authorize", body);
                    if ("table".equals(root.output)) {
                        root.out.print(Table.render(api.mapper().createArrayNode().add(res),
                                List.of("allowed", "reason", "decision_id")));
                    } else {
                        root.out.println(res.toPrettyString());
                    }
                    return res.path("allowed").asBoolean(false) ? 0 : 3;
                } catch (ApiException e) {
                    spec.commandLine().getErr().println("Error: " + e.getMessage());
                    return 1;
                } catch (IOException e) {
                    spec.commandLine().getErr().println("Error: invalid JSON argument: " + e.getMessage());
                    return 2;
                }
            }
        }
    }

    // ---- change requests (two-person rule) -------------------------------------------------------

    @Command(name = "change", description = "Review policy change requests (two-person rule, ADMIN).",
            subcommands = {ChangeCmd.ListCmd.class, ChangeCmd.ShowCmd.class, ChangeCmd.DiffCmd.class,
                    ChangeCmd.Approve.class, ChangeCmd.Reject.class, ChangeCmd.Cancel.class})
    static class ChangeCmd implements Runnable {
        @Spec CommandSpec spec;

        @Override public void run() { spec.commandLine().usage(root(spec).out); }

        @Command(name = "list", description = "List change requests.")
        static class ListCmd extends Base {
            @Option(names = "--status", description = "PENDING | APPROVED | REJECTED | CANCELLED") String status;
            @Override void execute(PacCli root, ApiClient api) {
                JsonNode res = api.request("GET", "/api/v1/change-requests" + (status == null ? "" : "?status=" + status), null);
                if ("table".equals(root.output)) {
                    root.out.print(Table.render(res, List.of("id", "type", "status", "name", "requested_by")));
                } else {
                    root.out.println(res.toPrettyString());
                }
            }
        }

        @Command(name = "show", description = "Show one change request.")
        static class ShowCmd extends Base {
            @Parameters(index = "0", paramLabel = "<id>") String id;
            @Override void execute(PacCli root, ApiClient api) {
                root.out.println(api.request("GET", "/api/v1/change-requests/" + id, null).toPrettyString());
            }
        }

        @Command(name = "diff", description = "Current policy text vs the text this request proposes.")
        static class DiffCmd extends Base {
            @Parameters(index = "0", paramLabel = "<id>") String id;
            @Override void execute(PacCli root, ApiClient api) {
                JsonNode res = api.request("GET", "/api/v1/change-requests/" + id + "/diff", null);
                res.path("lines").forEach(l -> root.out.println(l.asText()));
                root.out.println("(+" + res.path("additions").asInt() + " -" + res.path("deletions").asInt() + ")");
            }
        }

        @Command(name = "approve", description = "Approve and apply a change (not your own: two-person rule).")
        static class Approve extends Decide { @Override String verb() { return "approve"; } }

        @Command(name = "reject", description = "Reject a change request filed by someone else.")
        static class Reject extends Decide { @Override String verb() { return "reject"; } }

        @Command(name = "cancel", description = "Withdraw your own pending change request.")
        static class Cancel extends Decide { @Override String verb() { return "cancel"; } }

        /** approve / reject / cancel share one shape. */
        abstract static class Decide extends Base {
            @Parameters(index = "0", paramLabel = "<id>") String id;
            @Option(names = "--comment", description = "Optional note recorded with the decision") String comment;
            abstract String verb();
            @Override void execute(PacCli root, ApiClient api) {
                ObjectNode body = api.mapper().createObjectNode();
                if (comment != null) body.put("comment", comment);
                root.out.println(api.request("POST", "/api/v1/change-requests/" + id + "/" + verb(), body).toPrettyString());
            }
        }
    }

    // ---- audit -----------------------------------------------------------------------------------

    @Command(name = "audit", description = "Tamper-evident audit log (ADMIN).",
            subcommands = {AuditCmd.Verify.class, AuditCmd.Head.class})
    static class AuditCmd implements Runnable {
        @Spec CommandSpec spec;

        @Override public void run() { spec.commandLine().usage(root(spec).out); }

        @Command(name = "head", description = "Print the current chain head. Store it where the DB admin cannot write.")
        static class Head extends Base {
            @Override void execute(PacCli root, ApiClient api) {
                root.out.println(api.request("GET", "/api/v1/audit/head", null).toPrettyString());
            }
        }

        @Command(name = "verify", description = "Recompute the hash chain. Exit code 0 = intact, 4 = TAMPERING DETECTED.")
        static class Verify implements Callable<Integer> {
            @Spec CommandSpec spec;
            @Option(names = "--expect-seq", description = "Checkpoint seq from an earlier `audit head` (detects truncation)") Long expectSeq;
            @Option(names = "--expect-hash", description = "Checkpoint hash from the same `audit head`") String expectHash;

            @Override
            public Integer call() {
                PacCli root = PacCli.root(spec);
                if ((expectSeq == null) != (expectHash == null)) {
                    spec.commandLine().getErr().println("Error: --expect-seq and --expect-hash must be given together");
                    return 2;
                }
                try {
                    String q = expectSeq == null ? "" : "?expected_seq=" + expectSeq + "&expected_hash=" + expectHash;
                    JsonNode res = root.client().request("GET", "/api/v1/audit/verify" + q, null);
                    root.out.println(res.toPrettyString());
                    if (!res.path("valid").asBoolean(false)) {
                        spec.commandLine().getErr().println("TAMPERING DETECTED: " + res.path("reason").asText());
                        return 4;
                    }
                    return 0;
                } catch (ApiException e) {
                    spec.commandLine().getErr().println("Error: " + e.getMessage());
                    return 1;
                }
            }
        }
    }

    // ---- rebac -----------------------------------------------------------------------------------

    @Command(name = "rebac", description = "Relationship-based access control (Zanzibar-style tuples).",
            subcommands = {RebacCmd.Check.class, RebacCmd.Write.class, RebacCmd.Delete.class, RebacCmd.ListObjects.class})
    static class RebacCmd implements Runnable {
        @Spec CommandSpec spec;

        @Override public void run() { spec.commandLine().usage(root(spec).out); }

        @Command(name = "check", description = "Does SUBJECT hold RELATION on OBJECT? Exit code 0 = yes, 3 = no.")
        static class Check implements Callable<Integer> {
            @Spec CommandSpec spec;
            @Option(names = "--object", required = true, description = "type:id, e.g. doc:readme") String object;
            @Option(names = "--relation", required = true) String relation;
            @Option(names = "--subject", required = true, description = "type:id or type:id#relation, e.g. user:alice") String subject;

            @Override
            public Integer call() {
                PacCli root = PacCli.root(spec);
                try {
                    ApiClient api = root.client();
                    JsonNode res = api.request("POST", "/api/v1/rebac/check", api.mapper().createObjectNode()
                            .put("object", object).put("relation", relation).put("subject", subject));
                    root.out.println(res.toPrettyString());
                    return res.path("allowed").asBoolean(false) ? 0 : 3;
                } catch (ApiException e) {
                    spec.commandLine().getErr().println("Error: " + e.getMessage());
                    return 1;
                }
            }
        }

        abstract static class TupleCmd extends Base {
            @Option(names = "--object", required = true) String object;
            @Option(names = "--relation", required = true) String relation;
            @Option(names = "--subject", required = true) String subject;
            ObjectNode body(ApiClient api) {
                return api.mapper().createObjectNode().put("object", object).put("relation", relation).put("subject", subject);
            }
        }

        @Command(name = "write", description = "Write a relationship tuple (ADMIN).")
        static class Write extends TupleCmd {
            @Override void execute(PacCli root, ApiClient api) {
                root.out.println(api.request("POST", "/api/v1/rebac/tuples", body(api)).toPrettyString());
            }
        }

        @Command(name = "delete", description = "Delete a relationship tuple (ADMIN).")
        static class Delete extends TupleCmd {
            @Override void execute(PacCli root, ApiClient api) {
                api.request("DELETE", "/api/v1/rebac/tuples", body(api));
                root.out.println("Deleted " + object + "#" + relation + "@" + subject);
            }
        }

        @Command(name = "list-objects", description = "Which objects of a type can SUBJECT reach via RELATION?")
        static class ListObjects extends Base {
            @Option(names = "--type", required = true, description = "Object type, e.g. doc") String type;
            @Option(names = "--relation", required = true) String relation;
            @Option(names = "--subject", required = true) String subject;
            @Option(names = "--limit", defaultValue = "100") int limit;
            @Override void execute(PacCli root, ApiClient api) {
                root.out.println(api.request("POST", "/api/v1/rebac/list-objects", api.mapper().createObjectNode()
                        .put("object_type", type).put("relation", relation).put("subject", subject).put("limit", limit)).toPrettyString());
            }
        }
    }

    // ---- table rendering -----------------------------------------------------------------------

    static final class Table {
        private Table() {}

        static String render(JsonNode rows, List<String> columns) {
            List<List<String>> cells = new ArrayList<>();
            rows.forEach(row -> {
                List<String> line = new ArrayList<>();
                columns.forEach(c -> line.add(row.path(c).asText("")));
                cells.add(line);
            });
            int[] width = new int[columns.size()];
            for (int i = 0; i < width.length; i++) {
                width[i] = columns.get(i).length();
                for (List<String> line : cells) width[i] = Math.max(width[i], line.get(i).length());
            }
            StringBuilder sb = new StringBuilder();
            appendLine(sb, columns.stream().map(String::toUpperCase).toList(), width);
            for (List<String> line : cells) appendLine(sb, line, width);
            return sb.toString();
        }

        private static void appendLine(StringBuilder sb, List<String> cols, int[] width) {
            for (int i = 0; i < cols.size(); i++) {
                sb.append(String.format("%-" + width[i] + "s", cols.get(i)));
                if (i < cols.size() - 1) sb.append("  ");
            }
            sb.append('\n');
        }
    }
}
