package com.example.pac.support;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import org.testcontainers.containers.PostgreSQLContainer;

/**
 * JVM-wide singletons shared by all integration tests (one Postgres, one fake OPA) so Spring's
 * context cache keeps working. Only touched once a Spring context is actually being built,
 * i.e. after the Docker-availability check has passed.
 */
public final class Infra {

    public static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:15-alpine");
    public static final WireMockServer OPA = new WireMockServer(WireMockConfiguration.options().dynamicPort());

    static {
        POSTGRES.start();
        OPA.start();
    }

    private Infra() {}
}
