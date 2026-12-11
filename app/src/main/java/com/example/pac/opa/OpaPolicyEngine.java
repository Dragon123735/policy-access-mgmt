package com.example.pac.opa;

import com.example.pac.config.OpaProperties;
import com.example.pac.exception.Exceptions.InvalidPolicyException;
import com.example.pac.exception.Exceptions.PolicyEngineUnavailableException;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/** PolicyEngine backed by OPA's REST API (Data API + Policy API). */
@Component
public class OpaPolicyEngine implements PolicyEngine {

    private final RestClient rest;
    private final String packageName;

    public OpaPolicyEngine(RestClient.Builder builder, OpaProperties props) {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout((int) props.timeout().toMillis());
        factory.setReadTimeout((int) props.timeout().toMillis());
        this.rest = builder.clone().baseUrl(props.url()).requestFactory(factory).build();
        this.packageName = props.packageName();
    }

    @Override
    public Decision evaluate(Map<String, Object> input) {
        try {
            // Query the whole package so we get both `allow` and the `reasons` set in one call.
            JsonNode response = rest.post()
                    .uri("/v1/data/{pkg}", packageName)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(Map.of("input", input))
                    .retrieve()
                    .body(JsonNode.class);

            // OPA omits "result" when nothing is defined -> treat as deny (default-deny).
            JsonNode result = response == null ? null : response.get("result");
            boolean allowed = result != null && result.path("allow").asBoolean(false);

            List<String> reasons = new ArrayList<>();
            if (result != null && result.path("reasons").isArray()) {
                result.get("reasons").forEach(r -> reasons.add(r.asText()));
            }
            String reason = !reasons.isEmpty()
                    ? String.join("; ", reasons.stream().sorted().toList())
                    : (allowed ? "allowed by policy" : "no policy rule granted access (default deny)");
            return new Decision(allowed, reason);
        } catch (RestClientException e) {
            throw new PolicyEngineUnavailableException("OPA evaluation failed", e);
        }
    }

    @Override
    public void putPolicy(String id, String regoCode) {
        try {
            rest.put()
                    .uri("/v1/policies/{id}", id)
                    .contentType(MediaType.TEXT_PLAIN)
                    .body(regoCode)
                    .retrieve()
                    .toBodilessEntity();
        } catch (HttpClientErrorException e) {
            // 4xx from OPA = the module does not compile. Surface OPA's message to the author.
            throw new InvalidPolicyException(extractMessage(e));
        } catch (RestClientException e) {
            throw new PolicyEngineUnavailableException("Could not push policy to OPA", e);
        }
    }

    @Override
    public void deletePolicy(String id) {
        try {
            rest.delete().uri("/v1/policies/{id}", id).retrieve().toBodilessEntity();
        } catch (HttpClientErrorException.NotFound e) {
            // already gone: fine
        } catch (HttpClientErrorException e) {
            // e.g. other modules still depend on this one
            throw new InvalidPolicyException(extractMessage(e));
        } catch (RestClientException e) {
            throw new PolicyEngineUnavailableException("Could not delete policy from OPA", e);
        }
    }

    private static String extractMessage(HttpClientErrorException e) {
        try {
            JsonNode body = e.getResponseBodyAs(JsonNode.class);
            if (body != null && body.hasNonNull("message")) {
                StringBuilder sb = new StringBuilder(body.get("message").asText());
                // OPA lists the actual compile errors (message + line:col) in an "errors" array.
                body.path("errors").forEach(err -> {
                    sb.append(" | ").append(err.path("message").asText());
                    if (err.hasNonNull("location")) {
                        sb.append(" (line ").append(err.get("location").path("row").asInt()).append(')');
                    }
                });
                return sb.toString();
            }
        } catch (RuntimeException ignored) {
            // fall through to generic message
        }
        return "OPA rejected the request (" + e.getStatusCode().value() + ")";
    }
}
