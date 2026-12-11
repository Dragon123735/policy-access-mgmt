package com.example.pac.support;

import org.testcontainers.DockerClientFactory;

/** Kept separate from Infra so checking for Docker never starts a container. */
public final class DockerSupport {

    private DockerSupport() {}

    /** Used by @EnabledIf so integration tests are skipped (not failed) on machines without Docker. */
    public static boolean available() {
        try {
            return DockerClientFactory.instance().isDockerAvailable();
        } catch (Throwable t) {
            return false;
        }
    }
}
