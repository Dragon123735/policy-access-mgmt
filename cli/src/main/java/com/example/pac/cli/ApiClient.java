package com.example.pac.cli;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/** Minimal JSON-over-HTTP client for the PAC REST API. */
public class ApiClient {

    /** Any non-2xx answer or transport failure; message is safe to show the user. */
    public static class ApiException extends RuntimeException {
        public ApiException(String message) { super(message); }
    }

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final ObjectMapper mapper = new ObjectMapper();
    private final String baseUrl;
    private final String token;

    public ApiClient(String baseUrl, String token) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.token = token;
    }

    public ObjectMapper mapper() { return mapper; }

    /** @return parsed JSON body, or a null node for empty bodies (e.g. 204). */
    public JsonNode request(String method, String path, Object body) {
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(baseUrl + path))
                    .timeout(Duration.ofSeconds(15))
                    .header("Accept", "application/json");
            if (token != null && !token.isBlank()) {
                b.header("Authorization", "Bearer " + token);
            }
            if (body != null) {
                b.header("Content-Type", "application/json");
                b.method(method, HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body)));
            } else {
                b.method(method, HttpRequest.BodyPublishers.noBody());
            }
            HttpResponse<String> response = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
            int code = response.statusCode();
            if (code == 401) {
                throw new ApiException("401 Unauthorized: missing/expired token. Run `pac login` and set PAC_TOKEN.");
            }
            if (code == 403) {
                throw new ApiException("403 Forbidden: this operation requires the ADMIN role.");
            }
            if (code < 200 || code >= 300) {
                throw new ApiException(code + " " + describe(response.body()));
            }
            String text = response.body();
            return text == null || text.isBlank() ? mapper.nullNode() : mapper.readTree(text);
        } catch (IOException e) {
            throw new ApiException("Request failed: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ApiException("Interrupted");
        } catch (IllegalArgumentException e) {
            throw new ApiException("Invalid URL: " + baseUrl + path);
        }
    }

    private String describe(String body) {
        try {
            JsonNode n = mapper.readTree(body);
            StringBuilder sb = new StringBuilder(n.path("message").asText(n.path("error").asText("Error")));
            n.path("details").forEach(d -> sb.append("\n  - ").append(d.asText()));
            return sb.toString();
        } catch (IOException | RuntimeException e) {
            return body == null || body.isBlank() ? "Error" : body;
        }
    }
}
