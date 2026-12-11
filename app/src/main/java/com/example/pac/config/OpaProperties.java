package com.example.pac.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** OPA connection and bootstrap settings ({@code app.opa.*}). */
@ConfigurationProperties(prefix = "app.opa")
public record OpaProperties(
        @DefaultValue("http://localhost:8181") String url,
        @DefaultValue("authz") String packageName,
        @DefaultValue("2s") Duration timeout,
        @DefaultValue("true") boolean syncOnStartup,
        @DefaultValue("true") boolean seedSamplePolicies,
        /** Name of a Spring SSL bundle holding the client cert + CA for mutual TLS; blank = plain HTTP. */
        @DefaultValue("") String sslBundle,
        /** Second OPA used only to validate and simulate candidate policies; blank disables those features. */
        @DefaultValue("") String sandboxUrl) {}
